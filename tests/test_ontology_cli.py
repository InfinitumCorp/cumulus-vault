"""`cvault ontology describe|serve`: CLI entry point for the ontology agent surface.

Covers the token-file loader (permissions and validation), the non-loopback
bind guard, the schema-only describe output, and a real subprocess server
exercised over HTTP (auth, policy denial, dry-run, commit + persistence, MCP).
"""
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest

from cumulus_vault.cli import _load_ontology_tokens, main
from cumulus_vault.ontology import OntologyRegistry

ROOT_TOK = "root-token-0123456789abcdef00"
AUD_TOK = "aud-token-0123456789abcdef000"


def _write_tokens(path, mapping):
    path.write_text(json.dumps(mapping), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _request(port, path, body=None, token=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                 method="POST" if body is not None else "GET")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _start_server(tmp_path, db, tokens):
    proc = subprocess.Popen(
        [sys.executable, "-m", "cumulus_vault.cli", "--home", str(tmp_path / "home"), "ontology", "serve",
         "--db", str(db), "--tokens", str(tokens), "--port", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    box = {}

    def _read():
        box["line"] = proc.stdout.readline()

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(20)
    if not box.get("line"):
        proc.kill()
        proc.wait(timeout=10)
        raise AssertionError(f"server did not report its address: {proc.stderr.read()}")
    return proc, json.loads(box["line"])


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


def test_token_file_maps_principals_and_requires_private_mode(tmp_path):
    path = _write_tokens(tmp_path / "tokens.json", {"alice": "alice-token-0123456789abcdef", "root": ROOT_TOK})
    assert _load_ontology_tokens(path) == {"alice-token-0123456789abcdef": "alice", ROOT_TOK: "root"}
    os.chmod(path, 0o644)
    with pytest.raises(PermissionError, match="chmod 600"):
        _load_ontology_tokens(path)


@pytest.mark.parametrize("payload", [
    [],
    {},
    {"alice": "too-short"},
    {"alice": 1234567890123456789},
    {"alice": ROOT_TOK, "bob": ROOT_TOK},
    {"": ROOT_TOK},
    {"alice": ""},
], ids=["list", "empty", "short-token", "non-string", "duplicate-token", "blank-principal", "blank-token"])
def test_token_file_validation(tmp_path, payload):
    path = _write_tokens(tmp_path / "tokens.json", payload)
    with pytest.raises(ValueError):
        _load_ontology_tokens(path)


def test_serve_refuses_remote_bind_without_flag(tmp_path, capsys):
    tokens = _write_tokens(tmp_path / "tokens.json", {"root": ROOT_TOK})
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(tokens),
               "--host", "0.0.0.0", "--port", "0"])
    assert rc == 1
    assert "--allow-remote" in capsys.readouterr().err


def test_serve_reports_missing_token_file(tmp_path, capsys):
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve",
               "--tokens", str(tmp_path / "nope.json"), "--port", "0"])
    assert rc == 1
    assert "error:" in capsys.readouterr().err


def test_describe_prints_schema_only(tmp_path, capsys):
    db = tmp_path / "ontology.json"
    reg = OntologyRegistry(db)
    reg.put_object("Vault", {"vault_id": "v1", "name": "very-private-vault-name", "created_at": 1.0})
    rc = main(["--home", str(tmp_path / "home"), "ontology", "describe", "--db", str(db)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "very-private-vault-name" not in out
    schema = json.loads(out)
    assert set(schema["object_types"]) == {"Vault", "SecretMetadata", "KeyVersion", "AccessPolicy", "AuditEvent"}
    assert {"Vault-contains-SecretMetadata", "SecretMetadata-has-KeyVersion", "AccessPolicy-governs-Vault"} <= set(schema["link_types"])
    assert {"rotation_age", "access_count"} <= set(schema["metrics"])
    assert {"rotate_key_metadata", "grant_access", "revoke_access"} <= set(schema["actions"])


def test_serve_end_to_end_over_http(tmp_path):
    db = tmp_path / "ontology.json"
    reg = OntologyRegistry(db)
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 30, "algorithm": "inf512"})
    reg.grant_role("root", "ontology_admin")
    reg.grant_role("aud", "auditor")
    tokens = _write_tokens(tmp_path / "tokens.json", {"root": ROOT_TOK, "aud": AUD_TOK})
    proc, info = _start_server(tmp_path, db, tokens)
    try:
        port = info["port"]
        assert info["listening"] == f"http://127.0.0.1:{port}"
        assert info["principals"] == 2
        assert info["persistence"] == str(db)

        status, _ = _request(port, "/v1/ontology/schema")
        assert status == 401
        status, body = _request(port, "/v1/ontology/schema", token=ROOT_TOK)
        assert status == 200 and "KeyVersion" in body["result"]["object_types"]

        rotate = {"action": "rotate_key_metadata", "object_pk": "k1", "parameters": {"new_age": 45}}
        status, _ = _request(port, "/v1/ontology/tools/ontology_action", rotate, token=AUD_TOK)
        assert status == 403
        status, body = _request(port, "/v1/ontology/tools/ontology_action", rotate, token=ROOT_TOK)
        assert status == 200 and body["result"]["status"] == "simulated"
        assert OntologyRegistry(db).get_object("KeyVersion", "k1")["rotation_age_days"] == 30

        status, body = _request(port, "/v1/ontology/tools/ontology_action", {**rotate, "dry_run": False}, token=ROOT_TOK)
        assert status == 200 and body["result"]["status"] == "committed"
        reloaded = OntologyRegistry(db)
        assert reloaded.get_object("KeyVersion", "k1")["rotation_age_days"] == 45
        assert reloaded.verify_audit_log() and reloaded.audit_log[-1]["principal"] == "root"

        status, body = _request(port, "/v1/ontology/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=ROOT_TOK)
        assert status == 200 and any(t["name"] == "ontology_action" for t in body["result"]["tools"])
    finally:
        _stop(proc)


def test_serve_rejects_sub_second_sync_interval(tmp_path, capsys):
    tokens = _write_tokens(tmp_path / "tokens.json", {"root": ROOT_TOK})
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(tokens),
               "--port", "0", "--sync-interval", "0.1"])
    assert rc == 1
    assert "--sync-interval" in capsys.readouterr().err


def test_serve_periodic_sync_populates_ontology_under_lock(tmp_path):
    import time
    from cumulus_vault.ontology_agent import create_server
    from cumulus_vault.ontology_sync import sync_vault
    from cumulus_vault.storage import LocalBackend
    from cumulus_vault.vault import Vault

    home = tmp_path / "home"
    v = Vault(home, LocalBackend(home / "store"))
    v.init()
    reg = OntologyRegistry(tmp_path / "o.json")
    server = create_server(reg, {ROOT_TOK: "root"}, port=0)
    try:
        # the surface lock is re-entrant and shared with request handling
        with server.surface.locked():
            out = sync_vault(reg, v, now=time.time())
        assert out["key_versions"] == 1
        assert reg.get_object("KeyVersion", "current")["algorithm"]
    finally:
        server.server_close()


def test_describe_defaults_to_home_ontology_file(tmp_path, capsys):
    home = tmp_path / "home"
    home.mkdir()
    assert main(["--home", str(home), "ontology", "describe"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert "Vault" in schema["object_types"]


def test_token_file_rejects_oversized(tmp_path):
    path = tmp_path / "tokens.json"
    path.write_text(json.dumps({"alice": ROOT_TOK, "pad": "x" * (1024 * 1024 + 1)}), encoding="utf-8")
    os.chmod(path, 0o600)
    with pytest.raises(ValueError, match="too large"):
        _load_ontology_tokens(path)


def test_token_file_rejects_malformed_json_without_echoing_contents(tmp_path):
    path = tmp_path / "tokens.json"
    path.write_text('{"alice": "' + ROOT_TOK, encoding="utf-8")
    os.chmod(path, 0o600)
    with pytest.raises(ValueError) as exc:
        _load_ontology_tokens(path)
    assert ROOT_TOK not in str(exc.value)


def test_serve_reports_malformed_token_file(tmp_path, capsys):
    path = tmp_path / "tokens.json"
    path.write_text("not json " + ROOT_TOK, encoding="utf-8")
    os.chmod(path, 0o600)
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(path), "--port", "0"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "error:" in err and ROOT_TOK not in err


def test_serve_rejects_non_object_token_file_without_echoing_contents(tmp_path, capsys):
    path = tmp_path / "tokens.json"
    path.write_text('["' + ROOT_TOK + '"]', encoding="utf-8")
    os.chmod(path, 0o600)
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(path), "--port", "0"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "error:" in err and ROOT_TOK not in err


def test_serve_reports_token_path_that_is_a_directory(tmp_path, capsys):
    d = tmp_path / "tokdir"
    d.mkdir()
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(d), "--port", "0"])
    assert rc == 1
    assert "error:" in capsys.readouterr().err


def test_serve_reports_non_utf8_token_file(tmp_path, capsys):
    path = tmp_path / "tokens.json"
    path.write_bytes(b"\xff\xfe" + ROOT_TOK.encode("utf-8"))
    os.chmod(path, 0o600)
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(path), "--port", "0"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "error:" in err and ROOT_TOK not in err


def test_serve_reports_missing_token_file(tmp_path, capsys):
    rc = main(["--home", str(tmp_path / "home"), "ontology", "serve", "--tokens", str(tmp_path / "nope.json"), "--port", "0"])
    assert rc == 1
    assert "error:" in capsys.readouterr().err


def test_token_file_rejects_non_string_token_without_echoing_contents(tmp_path):
    path = _write_tokens(tmp_path / "tokens.json", {"root": 1234567890123456789, "aud": AUD_TOK})
    with pytest.raises(ValueError) as exc:
        _load_ontology_tokens(path)
    assert AUD_TOK not in str(exc.value)
    assert "1234567890123456789" not in str(exc.value)


def test_token_file_rejects_blank_principal(tmp_path):
    path = _write_tokens(tmp_path / "tokens.json", {"  ": ROOT_TOK})
    with pytest.raises(ValueError) as exc:
        _load_ontology_tokens(path)
    assert ROOT_TOK not in str(exc.value)
