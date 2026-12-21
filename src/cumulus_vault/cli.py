"""cvault command-line interface."""
from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import json
import os
import signal
import sys
import threading
from pathlib import Path

from . import crypto
from .storage import make_backend
from .anchor import anchor, damaged_proofs
from .ledger import LedgerError, is_int
from .vault import Vault


def _vault(args) -> Vault:
    home = Path(args.home).expanduser()
    return Vault(home, make_backend(args.backend, home / "store"))


def _master_from_env() -> bytes:
    """Read INF512_MASTER_KEY (64 bytes as hex or base64). Never logged."""
    raw = os.environ.get("INF512_MASTER_KEY", "")
    if not raw:
        raise RuntimeError("INF512_MASTER_KEY is not set")
    looks_hex = len(raw) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in raw)
    try:
        master = bytes.fromhex(raw) if looks_hex else base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error) as e:
        raise RuntimeError(f"INF512_MASTER_KEY is not valid hex/base64: {e}") from e
    if len(master) != crypto.MASTER_LEN:
        raise RuntimeError(f"INF512_MASTER_KEY must decode to {crypto.MASTER_LEN} bytes, got {len(master)}")
    return master


@contextlib.contextmanager
def _unwind_on_termination():
    """Turn SIGTERM/SIGHUP into ``SystemExit`` so temporary and staging files are cleaned up.

    Signals that are ignored (e.g. under nohup) or already handled are left alone.
    """

    def _exit(signum, _frame):
        raise SystemExit(128 + signum)

    installed = []
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGTERM", "SIGHUP"):
            signum = getattr(signal, name, None)
            if signum is not None and signal.getsignal(signum) == signal.SIG_DFL:
                signal.signal(signum, _exit)
                installed.append(signum)
    try:
        yield
    finally:
        for signum in installed:
            signal.signal(signum, signal.SIG_DFL)


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _load_ontology_tokens(path: Path) -> dict[str, str]:
    """Read a principal -> bearer token JSON map for `cvault ontology serve`.

    The file must not be readable or writable by group/others on POSIX. The
    server keeps only SHA-256 digests, and tokens are never printed or logged.
    """
    st = path.stat()
    if os.name == "posix" and (st.st_mode & 0o077):
        raise PermissionError(f"token file {path} is accessible by group/others; run: chmod 600 {path}")
    if st.st_size > 1024 * 1024:
        raise ValueError(f"token file {path} is too large (max 1 MiB)")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not data:
        raise ValueError(f"token file {path} must be a non-empty JSON object mapping principal -> token")
    tokens: dict[str, str] = {}
    seen: set[str] = set()
    for principal, token in data.items():
        if not isinstance(principal, str) or not principal.strip():
            raise ValueError("token file principals must be non-empty strings")
        if not isinstance(token, str) or len(token) < 16:
            raise ValueError(f"token for principal {principal!r} must be a string of at least 16 characters")
        if token in seen:
            raise ValueError(f"token file has a duplicate token for principal {principal!r}")
        seen.add(token)
        tokens[token] = principal
    return tokens


def _run_ontology(args) -> int:
    """`cvault ontology describe|serve`: schema summary and the agent HTTP surface."""
    from .ontology import OntologyRegistry
    from .ontology_agent import OntologyAgentSurface, create_server

    db = Path(args.db).expanduser() if args.db else Path(args.home).expanduser() / "ontology.json"
    if args.ontology_cmd == "describe":
        # Schema only: describe never returns data rows, so no role is needed.
        surface = OntologyAgentSurface(OntologyRegistry(db))
        print(json.dumps(surface.call_tool("schema-reader", "ontology_describe", {}), indent=2, sort_keys=True))
        return 0
    if args.ontology_cmd == "sync":
        from .ontology_sync import sync_vault
        print(json.dumps(sync_vault(OntologyRegistry(db), _vault(args)), sort_keys=True))
        return 0
    if args.ontology_cmd == "serve":
        if args.host not in _LOOPBACK_HOSTS and not args.allow_remote:
            raise ValueError(f"refusing to bind non-loopback host {args.host!r} without --allow-remote")
        if not 0 <= args.port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        if args.sync_interval and args.sync_interval < 1:
            raise ValueError("--sync-interval must be 0 (off) or at least 1 second")
        tokens = _load_ontology_tokens(Path(args.tokens).expanduser())
        registry = OntologyRegistry(db)
        server = create_server(registry, tokens, host=args.host, port=args.port)
        bound_host, bound_port = server.server_address[0], server.server_address[1]
        print(json.dumps({"listening": f"http://{bound_host}:{bound_port}", "host": bound_host, "port": bound_port,
                          "persistence": str(db), "principals": len(tokens)}), flush=True)
        stop = threading.Event()
        if args.sync_interval:
            from .ontology_sync import sync_vault
            vault = _vault(args)

            def _sync_loop() -> None:
                while not stop.wait(args.sync_interval):
                    try:
                        with server.surface.locked():
                            sync_vault(registry, vault)
                    except Exception as exc:  # keep serving; report the class only, never contents
                        print(json.dumps({"sync_error": type(exc).__name__}), file=sys.stderr, flush=True)

            threading.Thread(target=_sync_loop, name="ontology-sync", daemon=True).start()
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            server.server_close()
        return 0
    raise ValueError(f"unknown ontology command: {args.ontology_cmd}")


def main(argv: list[str] | None = None) -> int:
    with _unwind_on_termination():
        return _run(argv)


def _run(argv: list[str] | None) -> int:
    p = argparse.ArgumentParser(prog="cvault", description="Encrypted, verifiable backups to Filecoin")
    p.add_argument("--home", default=os.environ.get("CVAULT_HOME", "~/.cumulus-vault"))
    p.add_argument("--backend", choices=["local", "lighthouse"], default=os.environ.get("CVAULT_BACKEND", "local"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create a vault and encryption key (64-byte inf512-v1 master)")
    mk = sub.add_parser("master-key", help="print a freshly generated 64-byte inf512-v1 master key (hex)")
    mk.add_argument("--save-to", type=Path, default=None,
                    help="also install the key into this vault's key file (fails if one exists)")
    me = sub.add_parser("master-env", help="install the INF512_MASTER_KEY env value as this vault's key")
    me.add_argument("--force", action="store_true", help="rotate: replace the key, keeping the old one for old backups")
    b = sub.add_parser("backup", help="encrypt and store a file or folder")
    b.add_argument("path")
    b.add_argument("--label")
    r = sub.add_parser("restore", help="restore a backup")
    r.add_argument("dest")
    r.add_argument("--seq", type=int)
    r.add_argument("--force", action="store_true",
                   help="replace existing paths in dest (old copies kept in dest/.cvault-replaced-*)")
    v = sub.add_parser("verify", help="check the ledger and test-restore a backup")
    v.add_argument("--seq", type=int)
    pr = sub.add_parser("prune", help="retention: drop backups outside --keep-last/--keep-within (dry run unless --apply)")
    pr.add_argument("--keep-last", type=int, metavar="N", help="number of newest backups to keep (>= 1)")
    pr.add_argument("--keep-within", type=float, metavar="DAYS",
                    help="also keep every backup created in the last DAYS days (> 0)")
    pr.add_argument("--apply", action="store_true",
                    help="record the prune in the ledger and move local objects to store/pruned/")
    sub.add_parser("status", help="read-only health summary as JSON (exit 2 if anything needs attention)")
    sub.add_parser("log", help="show the backup ledger (exit 2 if its hash chain fails to verify)")
    sub.add_parser("anchor", help="timestamp the ledger head in Bitcoin (OpenTimestamps)")
    ont = sub.add_parser("ontology", help="Unity Ontology: schema summary and the policy-enforced agent surface")
    ont_sub = ont.add_subparsers(dest="ontology_cmd", required=True)
    ont_desc = ont_sub.add_parser("describe", help="print the ontology schema as JSON (types, links, metrics, actions; no rows)")
    ont_desc.add_argument("--db", type=Path, default=None, help="ontology JSON file (default: <home>/ontology.json)")
    ont_sync = ont_sub.add_parser("sync", help="upsert vault ledger/key metadata (never values) into the ontology file")
    ont_sync.add_argument("--db", type=Path, default=None, help="ontology JSON file (default: <home>/ontology.json)")
    ont_srv = ont_sub.add_parser("serve", help="serve the agent surface (REST + MCP JSON-RPC) on localhost")
    ont_srv.add_argument("--db", type=Path, default=None, help="ontology JSON file (default: <home>/ontology.json)")
    ont_srv.add_argument("--tokens", type=Path, required=True,
                         help="JSON file mapping principal -> bearer token (chmod 600); contents are never printed")
    ont_srv.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    ont_srv.add_argument("--port", type=int, default=8765, help="bind port (0 picks a free port)")
    ont_srv.add_argument("--sync-interval", type=float, default=0,
                         help="seconds between automatic vault syncs while serving (0 = off; minimum 1)")
    ont_srv.add_argument("--allow-remote", action="store_true", help="allow binding a non-loopback address")
    args = p.parse_args(argv)

    try:
        if args.cmd == "ontology":
            return _run_ontology(args)
        vault = _vault(args)
        if args.cmd == "init":
            print(f"Key created at {vault.init()} - keep an offline copy; without it backups cannot be restored.")
        elif args.cmd == "master-key":
            master = crypto.generate_key()
            if args.save_to is not None:
                target = Vault(Path(args.save_to).expanduser(),
                               make_backend("local", Path(args.save_to).expanduser() / "store"))
                target.import_master_key(master)
                print(f"Installed into {target.key_path}", file=sys.stderr)
            print(master.hex())
        elif args.cmd == "master-env":
            master = _master_from_env()
            if vault.key_path.exists() and not args.force:
                raise FileExistsError(f"key already exists: {vault.key_path} (use --force to replace)")
            archived = vault.rotate_master_key(master) if args.force else None
            if not args.force:
                vault.import_master_key(master)
            print(f"Installed INF512_MASTER_KEY into {vault.key_path}")
            if archived:
                print(f"Previous key kept at {archived} - keep it; older backups need it.")
        elif args.cmd == "backup":
            e = vault.backup(Path(args.path), args.label)
            print(f"Backup #{e['seq']} stored on {e['backend']}: {e['ref']}")
            if e.get("excluded_vault_files_total"):
                print(f"note: vault keys/store left out of the backup: "
                      f"{', '.join(map(repr, e['excluded_vault_files']))}", file=sys.stderr)
            if e.get("restore_skips_total"):
                print(f"warning: {e['restore_skips_total']} link(s)/special file(s) will not be recreated on restore: "
                      f"{', '.join(map(repr, e['restore_skips']))}", file=sys.stderr)
        elif args.cmd == "restore":
            e = vault.restore(Path(args.dest), args.seq, overwrite=args.force)
            if is_int(e.get("seq")):
                print(f"Restored backup #{e['seq']} to {args.dest}")
            else:
                which = "the newest backup" if args.seq is None else f"backup #{args.seq}"
                print(f"Restored {which} to {args.dest}")
                print("warning: its ledger entry has a damaged seq; run `cvault verify` to check the ledger",
                      file=sys.stderr)
            for problem in e.get("history_warnings", []):
                print(f"warning: {problem}; the restored data may not be the backup you expect, "
                      "run `cvault status`", file=sys.stderr)
            for name in e.get("skipped", []):
                print(f"warning: not restored (unsafe link or special file): {name!r}", file=sys.stderr)
            for path in e.get("stale_staging", []):
                print(f"warning: leftover from an interrupted restore, may hold decrypted data: {path!r} "
                      "(remove it once no other restore is running)", file=sys.stderr)
        elif args.cmd == "verify":
            res = vault.verify(args.seq)
            print(json.dumps(res, indent=2))
            if res.get("anchor_mismatches"):
                print(f"warning: anchor files do not match the ledger ({', '.join(res['anchor_mismatches'])}); "
                      "run `cvault status`", file=sys.stderr)
            if "anchor_error" in res:
                print(f"warning: could not check the anchor files: {res['anchor_error']}", file=sys.stderr)
            if "record_error" in res:
                print(f"warning: this result was not recorded in the ledger: {res['record_error']}",
                      file=sys.stderr)
            passed = res["ledger_ok"] and res.get("restore_ok") and res.get("anchor_mismatches") == []
            return 0 if passed and "record_error" not in res else 2
        elif args.cmd == "prune":
            if args.keep_last is None and args.keep_within is None:
                raise ValueError("prune needs --keep-last N and/or --keep-within DAYS")
            plan = vault.prune(args.keep_last, apply=args.apply, keep_within_days=args.keep_within)
            print(json.dumps(plan, indent=2))
            if plan["prune"] and not plan["applied"]:
                print("dry run: nothing changed; re-run with --apply to prune", file=sys.stderr)
            failures = zip(plan.get("retire_failed", []), plan.get("retire_errors", []))
            for seq, why in failures:
                print(f"warning: could not move the object of pruned backup #{seq}: {why}", file=sys.stderr)
            if plan.get("retire_failed"):
                print("fix the cause and re-run prune --apply to move what is left", file=sys.stderr)
                return 2
        elif args.cmd == "status":
            st = vault.status()
            print(json.dumps(st, indent=2))
            for problem in st["problems"]:
                print(f"warning: {problem}", file=sys.stderr)
            return 0 if st["healthy"] else 2
        elif args.cmd == "anchor":
            ok, msg = vault.ledger.verify()
            if not ok:
                raise RuntimeError(f"ledger check failed: {msg}")
            cp, proof = anchor(vault.ledger.entries(), vault.home / "anchors")
            if proof.name in damaged_proofs(proof.parent):
                # the first proof is kept, but it must not be reported as an anchor
                print(f"warning: not anchored: {proof} holds no usable calendar timestamp; it was left as it is. "
                      "Move it elsewhere and run anchor again, which timestamps the head as of now.",
                      file=sys.stderr)
                return 2
            print(f"Anchored {cp.name}; proof {proof} (run `ots upgrade` later, then `ots verify`)")
        elif args.cmd == "log":
            ok, msg = vault.ledger.verify()
            # a damaged or unreadable file has no entries that can be shown; the warning names the bad line
            with contextlib.suppress(LedgerError, OSError):
                for e in vault.ledger.entries():
                    print(json.dumps(e, sort_keys=True))
            if not ok:
                print(f"warning: ledger check failed: {msg}", file=sys.stderr)
                return 2
    except Exception as e:  # noqa: BLE001
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
