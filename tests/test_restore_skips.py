import io
import os
import tarfile

import pytest

from cumulus_vault.cli import main
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault, _restore_filter

pytestmark = pytest.mark.skipif(os.name != "posix", reason="symlinks and FIFOs")


def _make(tmp_path):
    vault = Vault(tmp_path / "vault", LocalBackend(tmp_path / "vault" / "store"))
    vault.init()
    src = tmp_path / "src"
    src.mkdir()
    (src / "f").write_text("data")
    return vault, src


@pytest.mark.parametrize("kind", ["absolute", "outside", "fifo"])
def test_unsafe_member_is_skipped_not_fatal(tmp_path, kind):
    vault, src = _make(tmp_path)
    if kind == "absolute":
        os.symlink("/etc/hostname", src / "bad")
    elif kind == "outside":
        os.symlink("../../elsewhere", src / "bad")
    else:
        os.mkfifo(src / "bad")
    entry = vault.backup(src)
    assert entry["restore_skips"] == ["src/bad"]
    assert entry["restore_skips_total"] == 1
    result = vault.verify()
    assert result["restore_ok"] and result["restore_skips_total"] == 1
    out = tmp_path / "out"
    assert vault.restore(out)["skipped"] == ["src/bad"]
    assert (out / "src" / "f").read_text() == "data"
    assert not os.path.lexists(out / "src" / "bad")


def test_hardlink_to_skipped_member_is_skipped(tmp_path):
    vault, src = _make(tmp_path)
    os.mkfifo(src / "a")
    os.link(src / "a", src / "b")
    vault.backup(src)
    out = tmp_path / "out"
    assert vault.restore(out)["skipped"] == ["src/a", "src/b"]
    assert sorted(p.name for p in (out / "src").iterdir()) == ["f"]


def test_safe_relative_link_is_kept_and_not_reported(tmp_path):
    vault, src = _make(tmp_path)
    os.symlink("f", src / "good")
    entry = vault.backup(src)
    assert "restore_skips" not in entry
    out = tmp_path / "out"
    assert "skipped" not in vault.restore(out)
    assert os.readlink(out / "src" / "good") == "f"


def test_recorded_skip_names_are_capped(tmp_path):
    vault, src = _make(tmp_path)
    for i in range(25):
        os.symlink("/nowhere", src / f"l{i:02}")
    entry = vault.backup(src)
    assert len(entry["restore_skips"]) == 20
    assert entry["restore_skips_total"] == 25
    assert vault.ledger.verify()[0]


@pytest.mark.parametrize("is_dir", [True, False])
def test_symlinked_source_is_followed(tmp_path, is_dir):
    vault, src = _make(tmp_path)
    link = tmp_path / "link"
    os.symlink(src if is_dir else src / "f", link)
    vault.backup(link)
    out = tmp_path / "out"
    vault.restore(out)
    restored = out / "link" / "f" if is_dir else out / "link"
    assert not restored.is_symlink()
    assert restored.read_text() == "data"


def test_special_file_source_is_rejected(tmp_path):
    vault, _ = _make(tmp_path)
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(ValueError, match="not a regular file or directory"):
        vault.backup(tmp_path / "pipe")
    assert vault.ledger.entries() == []


def test_path_traversal_still_aborts(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        tar.addfile(tarfile.TarInfo("../escape"), io.BytesIO())
    buf.seek(0)
    with tarfile.open(fileobj=buf) as tar, pytest.raises(tarfile.OutsideDestinationError):
        tar.extractall(tmp_path / "out", filter=_restore_filter([]))
    assert not (tmp_path / "escape").exists()


def test_cli_warns_on_backup_and_restore(tmp_path, capsys):
    vault, src = _make(tmp_path)
    os.symlink("/etc/hostname", src / "bad")
    home = ["--home", str(vault.home), "--backend", "local"]
    assert main([*home, "backup", str(src)]) == 0
    assert "will not be recreated" in capsys.readouterr().err
    assert main([*home, "restore", str(tmp_path / "out")]) == 0
    assert "not restored" in capsys.readouterr().err
