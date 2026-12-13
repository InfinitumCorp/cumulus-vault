import os

import pytest

from cumulus_vault import crypto
from cumulus_vault.cli import main
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault


def _make(tmp_path):
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / "f").write_text("data")
    (proj / "sub" / "g").write_text("more")
    home = proj / ".cv"
    vault = Vault(home, LocalBackend(home / "store"))
    vault.init()
    return vault, proj


def _tree(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))


def test_keys_and_store_are_left_out(tmp_path):
    vault, proj = _make(tmp_path)
    vault.rotate_master_key(crypto.generate_key())  # creates retired-keys/
    (vault.home / "vault.key.123.new").write_bytes(vault.key_path.read_bytes())
    vault.backup(proj)  # creates the store and the ledger
    entry = vault.backup(proj)
    assert sorted(entry["excluded_vault_files"]) == [
        "proj/.cv/retired-keys", "proj/.cv/store", "proj/.cv/vault.key", "proj/.cv/vault.key.123.new",
    ]
    assert entry["excluded_vault_files_total"] == 4
    assert vault.verify()["restore_ok"]
    out = tmp_path / "out"
    vault.restore(out)
    restored = [p for p in _tree(out / "proj") if not p.endswith(".lock")]
    assert restored == [".cv", ".cv/ledger.jsonl", "f", "sub", "sub/g"]


@pytest.mark.skipif(os.name != "posix", reason="links")
def test_hardlinks_and_symlink_targets_of_the_key_are_left_out(tmp_path):
    vault, proj = _make(tmp_path)
    real = proj / "real.key"  # the key file is a symlink to a file elsewhere in the source
    os.replace(vault.key_path, real)
    os.symlink(real, vault.key_path)
    os.link(real, proj / "copy-a")
    os.link(real, proj / "sub" / "copy-b")
    vault.backup(proj)
    out = tmp_path / "out"
    assert "skipped" not in vault.restore(out)
    assert _tree(out / "proj") == [".cv", "f", "sub", "sub/g"]


@pytest.mark.parametrize("target", ["vault.key", "store", "retired-keys", "retired-keys/old.key"])
def test_backing_up_keys_or_store_is_refused(tmp_path, target):
    vault, _ = _make(tmp_path)
    (vault.home / "store").mkdir()
    (vault.home / "retired-keys").mkdir()
    (vault.home / "retired-keys" / "old.key").write_bytes(bytes(64))
    with pytest.raises(ValueError, match="refusing"):
        vault.backup(vault.home / target)
    assert vault.ledger.entries() == []


def test_unrelated_backup_records_no_exclusions(tmp_path):
    vault, proj = _make(tmp_path)
    assert "excluded_vault_files" not in vault.backup(proj / "sub")


@pytest.mark.parametrize("cwd,arg,name", [("proj", ".", "proj"), ("proj/sub", "..", "proj"), ("proj/sub", ".", "sub")])
def test_dot_sources_are_named_and_restorable(tmp_path, monkeypatch, cwd, arg, name):
    vault, _ = _make(tmp_path)
    monkeypatch.chdir(tmp_path / cwd)
    entry = vault.backup(arg)
    assert entry["label"] == name
    out = tmp_path / "out"
    vault.restore(out)
    assert [p.name for p in out.iterdir()] == [name]
    assert (out / name / ("g" if name == "sub" else "f")).is_file()


def test_cli_reports_what_was_left_out(tmp_path, capsys):
    vault, proj = _make(tmp_path)
    assert main(["--home", str(vault.home), "--backend", "local", "backup", str(proj)]) == 0
    assert "proj/.cv/vault.key" in capsys.readouterr().err
