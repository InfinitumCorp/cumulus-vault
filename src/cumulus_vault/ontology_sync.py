"""Sync real vault state into ontology objects (metadata only, never secret values).

Mapping (all read-only on the vault; key files are only ``stat``-ed, never read):

* Vault          one per vault home (id = short hash of the resolved path)
* SecretMetadata one per backup label; ``version_count`` = backups recorded under it,
                 ``status`` = "live" while any is unpruned, else "pruned"
* KeyVersion     the current key ("current") and each retired key ("retired-N", oldest first);
                 ``rotation_age_days`` comes from the key file mtime
* AuditEvent     one per ledger entry ("ledger-<seq>"), action = entry type
* AccessPolicy   owned by the ontology (role bindings); never touched here

Objects are upserted and never deleted, so history survives a prune. The sync is idempotent.
KeyVersions are not linked to SecretMetadata because a backup does not record which key
sealed it; inventing that link would be false provenance.

Known limit: KeyVersion ids ("current", "retired-N") and AuditEvent ids ("ledger-<seq>") are not
namespaced per vault, so sync one vault per registry file; syncing a second vault into the same
registry overwrites those objects. SecretMetadata is protected (see sync_vault).
"""
from __future__ import annotations

import hashlib
import time
from typing import Any

from .ledger import is_int
from .ontology import OntologyRegistry, SchemaError
from .vault import Vault

_KEY_FORMATS = {64: "inf512-v1", 32: "legacy-256"}


def vault_id(vault: Vault) -> str:
    return hashlib.sha256(str(vault.home.resolve()).encode()).hexdigest()[:16]


def _entry_ts(entry: dict[str, Any]) -> float | None:
    """Ledger created_at as float, or None when absent/non-integer (bools rejected)."""
    v = entry.get("created_at")
    return float(v) if is_int(v) else None


def _age_days(mtime: float, now: float) -> int:
    return max(0, int((now - mtime) // 86400))


def _stat_or_none(path):
    try:
        return path.stat()
    except OSError:  # file rotated away mid-sync
        return None


def _key_versions(vault: Vault, now: float) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    stats = []
    if vault.retired_dir.is_dir():
        for path in vault.retired_dir.glob("*.key"):
            st = _stat_or_none(path)
            if st is not None:
                stats.append((st.st_mtime, path.name, st))
    for i, (_, _, st) in enumerate(sorted(stats, key=lambda t: (t[0], t[1])), start=1):
        found.append({"key_id": f"retired-{i}", "rotation_age_days": _age_days(st.st_mtime, now),
                      "algorithm": _KEY_FORMATS.get(st.st_size, "unknown")})
    st = _stat_or_none(vault.key_path)
    if st is not None:
        found.append({"key_id": "current", "rotation_age_days": _age_days(st.st_mtime, now),
                      "algorithm": _KEY_FORMATS.get(st.st_size, "unknown")})
    return found


def sync_vault(registry: OntologyRegistry, vault: Vault, *, now: float | None = None) -> dict[str, Any]:
    """Upsert the vault's ledger and key metadata into ``registry``; return counts."""
    now = time.time() if now is None else now
    entries = vault.ledger.entries()
    pruned = vault._pruned_seqs(entries)
    vid = vault_id(vault)
    created = min((t for t in map(_entry_ts, entries) if t is not None), default=now)
    registry.put_object("Vault", {"vault_id": vid, "name": vault.home.resolve().name or "vault", "created_at": created})

    labels: dict[str, dict[str, int]] = {}
    for e in entries:
        if (e.get("type") != "backup" or not is_int(e.get("seq"))
                or not isinstance(e.get("label"), str) or not e["label"]):
            continue
        c = labels.setdefault(e["label"], {"total": 0, "live": 0})
        c["total"] += 1
        if e["seq"] not in pruned:
            c["live"] += 1
    linked = {(lk["source_pk"], lk["target_pk"]) for lk in registry.links
              if lk["link_type"] == "Vault-contains-SecretMetadata"}
    new_links = 0
    owned_elsewhere = {lk["target_pk"] for lk in registry.links
                       if lk["link_type"] == "Vault-contains-SecretMetadata" and lk["source_pk"] != vid}
    for label, c in sorted(labels.items()):
        if label in owned_elsewhere:
            # one-to-many: never overwrite metadata owned by another vault
            continue
        registry.put_object("SecretMetadata", {"secret_name": label, "version_count": c["total"],
                                               "status": "live" if c["live"] else "pruned"})
        if (vid, label) not in linked:
            try:
                registry.link_objects("Vault-contains-SecretMetadata", vid, label)
                new_links += 1
            except SchemaError:
                # one-to-many: a label already owned by another vault stays with it
                pass

    keys = _key_versions(vault, now)
    for k in keys:
        registry.put_object("KeyVersion", k)

    events = 0
    for e in entries:
        if not is_int(e.get("seq")) or not isinstance(e.get("type"), str):
            continue
        ts = _entry_ts(e) or 0.0
        registry.put_object("AuditEvent", {"event_id": f"ledger-{e['seq']}", "action": e["type"], "timestamp": ts})
        events += 1
    for up, how, down in (("vault:ledger", "sync_vault: backup labels", "SecretMetadata"),
                          ("vault:ledger", "sync_vault: ledger entries", "AuditEvent"),
                          ("vault:key-files", "sync_vault: key file stat (age, size only)", "KeyVersion"),
                          ("vault:home", "sync_vault: vault directory", "Vault")):
        registry.add_lineage(up, how, down, upstream_kind="source", recorded_by="ontology_sync")
    return {"vault_id": vid, "secrets": len(labels), "key_versions": len(keys),
            "audit_events": events, "new_links": new_links}
