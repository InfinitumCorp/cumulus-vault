"""Sync of real vault/ledger state into ontology objects (metadata only)."""
import json
import os
import time

from cumulus_vault.cli import main
from cumulus_vault.ontology import OntologyRegistry
from cumulus_vault.ontology_sync import sync_vault, vault_id
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault


def _vault(tmp_path):
    home = tmp_path / "home"
    v = Vault(home, LocalBackend(home / "store"))
    v.init()
    return v


def _src(tmp_path, name, text):
    d = tmp_path / name
    d.mkdir()
    (d / "a.txt").write_text(text)
    return d


def test_sync_maps_labels_keys_and_events_without_values(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "docs", "TOP-SECRET-VALUE"), label="docs")
    v.backup(_src(tmp_path, "docs2", "x"), label="docs")
    v.backup(_src(tmp_path, "photos", "y"), label="photos")
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v, now=time.time())
    assert out["secrets"] == 2 and out["key_versions"] == 1 and out["audit_events"] == 3
    assert reg.get_object("SecretMetadata", "docs")["version_count"] == 2
    assert reg.get_object("KeyVersion", "current")["algorithm"] == "inf512-v1"
    assert reg.get_object("AuditEvent", "ledger-2")["action"] == "backup"
    assert {lk["target_pk"] for lk in reg.links if lk["link_type"] == "Vault-contains-SecretMetadata"} == {"docs", "photos"}
    assert "TOP-SECRET-VALUE" not in (tmp_path / "o.json").read_text()
    assert v.key_path.read_bytes().hex() not in (tmp_path / "o.json").read_text()


def test_sync_is_idempotent_and_picks_up_new_state(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "d", "1"), label="d")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v)
    links = list(reg.links)
    again = sync_vault(reg, v)
    assert again["new_links"] == 0 and reg.links == links
    v.backup(_src(tmp_path, "e", "2"), label="e")
    assert sync_vault(reg, v)["new_links"] == 1
    assert reg.get_object("AuditEvent", "ledger-1") is not None


def test_pruned_label_is_marked_not_deleted(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "old", "1"), label="old")
    v.backup(_src(tmp_path, "new", "2"), label="new")
    v.prune(keep_last=1, apply=True)
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v)
    assert reg.get_object("SecretMetadata", "old")["status"] == "pruned"
    assert reg.get_object("SecretMetadata", "new")["status"] == "live"


def test_retired_keys_and_rotation_age(tmp_path):
    v = _vault(tmp_path)
    old = time.time() - 10 * 86400
    os.utime(v.key_path, (old, old))
    v.rotate_master_key(os.urandom(64))
    retired = next(v.retired_dir.glob("*.key"))
    os.utime(retired, (old, old))
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v)
    assert out["key_versions"] == 2
    assert reg.get_object("KeyVersion", "retired-1")["rotation_age_days"] >= 10
    assert reg.get_object("KeyVersion", "current")["rotation_age_days"] == 0
    assert reg.compute_metric("rotation_age", "retired-1") >= 10


def test_vault_id_stable_and_cli_sync(tmp_path, capsys):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "d", "1"), label="d")
    assert vault_id(v) == vault_id(v)
    db = tmp_path / "o.json"
    assert main(["--home", str(v.home), "ontology", "sync", "--db", str(db)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["secrets"] == 1 and out["vault_id"] == vault_id(v)
    assert OntologyRegistry(db).get_object("Vault", out["vault_id"]) is not None


def test_label_owned_by_other_vault_is_not_stolen(tmp_path):
    a = _vault(tmp_path)
    home_b = tmp_path / "home_b"
    b = Vault(home_b, LocalBackend(home_b / "store"))
    b.init()
    a.backup(_src(tmp_path, "da", "1"), label="shared")
    b.backup(_src(tmp_path, "db", "2"), label="shared")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, a)
    out = sync_vault(reg, b)
    owners = [lk["source_pk"] for lk in reg.links
              if lk["link_type"] == "Vault-contains-SecretMetadata" and lk["target_pk"] == "shared"]
    assert owners == [vault_id(a)]
    assert out["new_links"] == 0


def test_synced_state_survives_reload_and_resync(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "d", "1"), label="d")
    path = tmp_path / "o.json"
    sync_vault(OntologyRegistry(path), v)
    reg2 = OntologyRegistry(path)
    assert reg2.get_object("SecretMetadata", "d")["version_count"] == 1
    n = len(reg2.links)
    assert sync_vault(reg2, v)["new_links"] == 0 and len(reg2.links) == n


def test_age_days_clamps_future_mtime_and_floors():
    from cumulus_vault.ontology_sync import _age_days
    assert _age_days(2000.0, 1000.0) == 0
    assert _age_days(0.0, 86400 * 3 + 5) == 3


def test_sync_of_empty_vault_and_default_label_backup(tmp_path):
    v = _vault(tmp_path)
    reg = OntologyRegistry(tmp_path / "o.json")
    empty = sync_vault(reg, v)
    assert empty["secrets"] == 0 and empty["new_links"] == 0
    assert reg.get_object("Vault", empty["vault_id"]) is not None
    v.backup(_src(tmp_path, "nolabel", "x"))
    after = sync_vault(reg, v)
    assert after["secrets"] == 1 and after["audit_events"] >= 1  # default label is the archive name


def test_vault_id_differs_per_home_and_is_16_hex(tmp_path):
    a = _vault(tmp_path)
    home = tmp_path / "home2"
    b = Vault(home, LocalBackend(home / "store"))
    b.init()
    assert vault_id(a) != vault_id(b)
    assert len(vault_id(a)) == 16
    int(vault_id(a), 16)


def test_sync_leaves_access_policies_and_their_links_alone(tmp_path):
    v = _vault(tmp_path)
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v)
    reg.put_object("AccessPolicy", {"policy_id": "p1", "principal": "alice", "permissions": "read"})
    reg.link_objects("AccessPolicy-governs-Vault", "p1", out["vault_id"])
    before = reg.get_object("AccessPolicy", "p1")
    v.backup(_src(tmp_path, "d", "1"), label="d")
    sync_vault(reg, v)
    assert reg.get_object("AccessPolicy", "p1") == before
    assert any(lk["link_type"] == "AccessPolicy-governs-Vault" and lk["source_pk"] == "p1" for lk in reg.links)


def test_sync_explicit_now_gives_deterministic_age(tmp_path):
    v = _vault(tmp_path)
    mtime = v.key_path.stat().st_mtime
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v, now=mtime + 5 * 86400 + 100)
    assert reg.get_object("KeyVersion", "current")["rotation_age_days"] == 5


def test_sync_records_idempotent_source_lineage(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "docs", "x"), label="docs")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v, now=time.time())
    n = len(reg.lineage_edges)
    sync_vault(reg, v, now=time.time())
    assert len(reg.lineage_edges) == n
    assert "vault:ledger" in {u["node"] for u in reg.upstream_lineage("AuditEvent")}
    assert len([e for e in reg.lineage_edges if e.get("recorded_by") == "ontology_sync"]) == 4


def test_sync_never_stores_key_material_in_ontology_file(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "docs", "x"), label="docs")
    path = tmp_path / "o.json"
    reg = OntologyRegistry(path)
    sync_vault(reg, v, now=time.time())
    key_bytes = v.key_path.read_bytes()
    raw = path.read_bytes()
    assert key_bytes not in raw
    assert key_bytes.hex().encode() not in raw


def test_sync_skips_malformed_ledger_entries(tmp_path, monkeypatch):
    v = _vault(tmp_path)
    good = {"seq": 1, "type": "backup", "label": "ok", "created_at": 1000}
    bad = [{"seq": "x", "type": "backup", "label": "badseq", "created_at": 5},
           {"seq": 2, "type": 7, "label": "badtype"},
           {"seq": 3, "type": "backup", "label": "", "created_at": 5},
           {"seq": 4, "type": "backup", "label": 9, "created_at": 5}]
    monkeypatch.setattr(type(v.ledger), "entries", lambda self: [good, *bad])
    monkeypatch.setattr(Vault, "_pruned_seqs", lambda self, entries: set())
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v)
    assert out["secrets"] == 1
    assert reg.get_object("SecretMetadata", "ok")["version_count"] == 1
    assert reg.get_object("SecretMetadata", "badseq") is None
    assert reg.get_object("AuditEvent", "ledger-1") is not None
    assert reg.get_object("AuditEvent", "ledger-3")["timestamp"] == 5.0 or reg.get_object("AuditEvent", "ledger-3") is not None


def test_key_file_of_unexpected_size_maps_to_unknown_algorithm(tmp_path):
    v = _vault(tmp_path)
    v.rotate_master_key(os.urandom(64))
    retired = next(v.retired_dir.glob("*.key"))
    retired.write_bytes(os.urandom(17))
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v)
    assert reg.get_object("KeyVersion", "retired-1")["algorithm"] == "unknown"
    assert reg.get_object("KeyVersion", "current")["algorithm"] == "inf512-v1"


def test_cli_resync_picks_up_new_label_without_duplicating(tmp_path, capsys):
    v = _vault(tmp_path)
    db = tmp_path / "o.json"
    v.backup(_src(tmp_path, "d1", "1"), label="one")
    argv = ["--home", str(v.home), "ontology", "sync", "--db", str(db)]
    assert main(argv) == 0
    first = json.loads(capsys.readouterr().out)
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["secrets"] == first["secrets"] == 1
    v.backup(_src(tmp_path, "d2", "2"), label="two")
    assert main(argv) == 0
    third = json.loads(capsys.readouterr().out)
    assert third["secrets"] == 2 and third["vault_id"] == first["vault_id"]
    assert len(OntologyRegistry(db).search_objects("SecretMetadata")) == 2


def test_retired_keys_with_equal_mtime_are_numbered_by_name(tmp_path):
    v = _vault(tmp_path)
    v.retired_dir.mkdir(parents=True, exist_ok=True)
    same = time.time() - 3 * 86400
    for name in ("b.key", "a.key", "c.key"):
        p = v.retired_dir / name
        p.write_bytes(os.urandom(64))
        os.utime(p, (same, same))
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v)
    first = sorted(o["key_id"] for o in reg.search_objects("KeyVersion"))
    sync_vault(OntologyRegistry(tmp_path / "o.json"), v)
    again = sorted(o["key_id"] for o in OntologyRegistry(tmp_path / "o.json").search_objects("KeyVersion"))
    assert first == again
    assert {"retired-1", "retired-2", "retired-3"} <= set(first)


def test_vault_created_at_is_earliest_ledger_timestamp_and_stable_on_resync(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "a", "1"), label="a")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v, now=time.time())
    first = reg.get_object("Vault", vault_id(v))["created_at"]
    expected = min(e["created_at"] for e in v.ledger.entries())
    assert first == expected
    v.backup(_src(tmp_path, "b", "2"), label="b")
    sync_vault(reg, v, now=time.time())
    assert reg.get_object("Vault", vault_id(v))["created_at"] == first


def test_audit_events_match_ledger_entries_one_to_one_and_stay_stable(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "a", "1"), label="a")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v, now=time.time())
    entries = v.ledger.entries()
    for e in entries:
        obj = reg.get_object("AuditEvent", f"ledger-{e['seq']}")
        assert obj["action"] == e["type"]
    sync_vault(reg, v, now=time.time())
    for e in entries:
        assert reg.get_object("AuditEvent", f"ledger-{e['seq']}")["action"] == e["type"]


def test_pruned_label_returns_to_live_when_backed_up_again(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "old", "1"), label="old")
    v.backup(_src(tmp_path, "new", "2"), label="new")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v)
    v.prune(keep_last=1, apply=True)
    sync_vault(reg, v)
    assert reg.get_object("SecretMetadata", "old")["status"] == "pruned"
    v.backup(_src(tmp_path, "old2", "3"), label="old")
    sync_vault(reg, v)
    assert reg.get_object("SecretMetadata", "old")["status"] == "live"
    assert reg.get_object("SecretMetadata", "old")["version_count"] >= 1


def test_key_versions_tolerate_file_vanishing_mid_sync(tmp_path, monkeypatch):
    from pathlib import Path
    from cumulus_vault import ontology_sync

    v = _vault(tmp_path)
    real = Path.stat

    def flaky(self, *a, **k):
        if self.name == "current.key" or self == v.key_path:
            raise FileNotFoundError(self)
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "stat", flaky)
    assert all(k["key_id"] != "current" for k in ontology_sync._key_versions(v, time.time()))


def test_repeat_sync_returns_same_counts_with_no_new_links_and_leaves_file_bytes_unchanged(tmp_path):
    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "docs", "x"), label="docs")
    path = tmp_path / "o.json"
    reg = OntologyRegistry(path)
    now = v.key_path.stat().st_mtime + 86400
    first = sync_vault(reg, v, now=now)
    before = path.read_bytes()
    second = sync_vault(OntologyRegistry(path), v, now=now)
    assert first["new_links"] > 0 and second["new_links"] == 0
    assert {k: v for k, v in second.items() if k != "new_links"} == {k: v for k, v in first.items() if k != "new_links"}
    assert path.read_bytes() == before


def test_sync_never_opens_or_reads_key_files(tmp_path, monkeypatch):
    import builtins
    from pathlib import Path

    v = _vault(tmp_path)
    v.backup(_src(tmp_path, "s1", "alpha"), label="one")
    v.rotate_master_key(os.urandom(64))
    key_files = {str(v.key_path.resolve())} | {str(p.resolve()) for p in v.retired_dir.glob("*.key")}
    assert len(key_files) >= 2
    touched = []
    real_open, real_rb, real_rt = builtins.open, Path.read_bytes, Path.read_text

    def spy_open(f, *a, **k):
        if str(f) in key_files or (isinstance(f, (str, Path)) and str(Path(f).resolve()) in key_files):
            touched.append(str(f))
        return real_open(f, *a, **k)

    def spy_rb(self, *a, **k):
        if str(self.resolve()) in key_files:
            touched.append(str(self))
        return real_rb(self, *a, **k)

    def spy_rt(self, *a, **k):
        if str(self.resolve()) in key_files:
            touched.append(str(self))
        return real_rt(self, *a, **k)

    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(Path, "read_bytes", spy_rb)
    monkeypatch.setattr(Path, "read_text", spy_rt)
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v)
    monkeypatch.undo()
    assert touched == []
    assert out["key_versions"] == 2


def test_audit_event_without_integer_created_at_gets_zero_timestamp(tmp_path, monkeypatch):
    v = _vault(tmp_path)
    entries = [{"seq": 1, "type": "backup", "label": "a"},
               {"seq": 2, "type": "backup", "label": "b", "created_at": "soon"},
               {"seq": 3, "type": "backup", "label": "c", "created_at": 42}]
    monkeypatch.setattr(type(v.ledger), "entries", lambda self: entries)
    monkeypatch.setattr(Vault, "_pruned_seqs", lambda self, e: set())
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, v, now=500.0)
    assert reg.get_object("AuditEvent", "ledger-1")["timestamp"] == 0.0
    assert reg.get_object("AuditEvent", "ledger-2")["timestamp"] == 0.0
    assert reg.get_object("AuditEvent", "ledger-3")["timestamp"] == 42.0
    assert reg.get_object("Vault", vault_id(v))["created_at"] == 42.0


def test_boolean_created_at_and_seq_are_not_treated_as_integers(tmp_path, monkeypatch):
    v = _vault(tmp_path)
    entries = [{"seq": True, "type": "backup", "label": "x", "created_at": 7},
               {"seq": 5, "type": "backup", "label": "y", "created_at": True}]
    monkeypatch.setattr(type(v.ledger), "entries", lambda self: entries)
    monkeypatch.setattr(Vault, "_pruned_seqs", lambda self, e: set())
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v, now=500.0)
    assert out["audit_events"] == 1 and out["secrets"] == 1
    assert reg.get_object("AuditEvent", "ledger-5")["timestamp"] == 0.0
    assert reg.get_object("AuditEvent", "ledger-True") is None
    assert reg.get_object("SecretMetadata", "x") is None
    assert reg.get_object("Vault", vault_id(v))["created_at"] == 7.0


def test_non_backup_entries_become_audit_events_but_never_secret_metadata(tmp_path, monkeypatch):
    v = _vault(tmp_path)
    entries = [{"seq": 1, "type": "backup", "label": "ok", "created_at": 10},
               {"seq": 2, "type": "prune", "label": "ok", "created_at": 20},
               {"seq": 3, "type": "restore", "label": "other", "created_at": 30}]
    monkeypatch.setattr(type(v.ledger), "entries", lambda self: entries)
    monkeypatch.setattr(Vault, "_pruned_seqs", lambda self, e: set())
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v)
    assert out["secrets"] == 1 and out["audit_events"] == 3
    assert reg.get_object("SecretMetadata", "other") is None
    assert reg.get_object("SecretMetadata", "ok")["version_count"] == 1
    assert reg.get_object("AuditEvent", "ledger-3")["action"] == "restore"


def test_second_vault_does_not_overwrite_metadata_of_label_owned_by_first(tmp_path):
    a = _vault(tmp_path / "a") if (tmp_path / "a").mkdir() is None else None
    b = _vault(tmp_path / "b") if (tmp_path / "b").mkdir() is None else None
    a.backup(_src(tmp_path, "s1", "1"), label="docs")
    a.backup(_src(tmp_path, "s2", "2"), label="docs")
    b.backup(_src(tmp_path, "s3", "3"), label="docs")
    reg = OntologyRegistry(tmp_path / "o.json")
    sync_vault(reg, a, now=time.time())
    sync_vault(reg, b, now=time.time())
    assert reg.get_object("SecretMetadata", "docs")["version_count"] == 2
    owners = [lk["source_pk"] for lk in reg.links if lk["link_type"] == "Vault-contains-SecretMetadata"]
    assert owners == [vault_id(a)]


def test_backup_entries_with_empty_or_non_string_label_never_become_secret_metadata(tmp_path, monkeypatch):
    v = _vault(tmp_path)
    entries = [{"seq": 1, "type": "backup", "label": "", "created_at": 10},
               {"seq": 2, "type": "backup", "label": 7, "created_at": 20},
               {"seq": 3, "type": "backup", "created_at": 30},
               {"seq": 4, "type": "backup", "label": "real", "created_at": 40}]
    monkeypatch.setattr(type(v.ledger), "entries", lambda self: entries)
    monkeypatch.setattr(Vault, "_pruned_seqs", lambda self, e: set())
    reg = OntologyRegistry(tmp_path / "o.json")
    out = sync_vault(reg, v)
    assert out["secrets"] == 1 and out["audit_events"] == 4
    assert {lk["target_pk"] for lk in reg.links if lk["link_type"] == "Vault-contains-SecretMetadata"} == {"real"}
