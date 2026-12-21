import os
import signal

import pytest

from cumulus_vault.cli import main
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX signals")


def _make(tmp_path):
    vault = Vault(tmp_path / "vault", LocalBackend(tmp_path / "vault" / "store"))
    vault.init()
    src = tmp_path / "src"
    src.mkdir()
    (src / "f").write_text("data")
    vault.backup(src)
    return vault, ["--home", str(vault.home), "--backend", "local"]


# SIGHUP does not exist on Windows; the module is skipped there but must still import.
_SIGNALS = [signal.SIGTERM, *([signal.SIGHUP] if hasattr(signal, "SIGHUP") else [])]


@pytest.mark.parametrize("signum", _SIGNALS)
def test_terminated_restore_removes_staging(tmp_path, monkeypatch, signum):
    _, home = _make(tmp_path)
    previous = signal.signal(signum, signal.SIG_DFL)
    seen = []

    def _killed(staging, dest, overwrite):
        seen.append((staging / "src" / "f").read_text())
        # Never send the signal unhandled: that would kill the test runner.
        assert callable(signal.getsignal(signum))
        os.kill(os.getpid(), signum)

    monkeypatch.setattr(Vault, "_move_into_place", staticmethod(_killed))
    out = tmp_path / "out"
    try:
        with pytest.raises(SystemExit) as exc:
            main([*home, "restore", str(out)])
        assert signal.getsignal(signum) == signal.SIG_DFL  # handler restored
    finally:
        signal.signal(signum, previous)
    assert exc.value.code == 128 + signum
    assert seen == ["data"]
    assert list(out.iterdir()) == []


def test_ignored_signal_stays_ignored(tmp_path, monkeypatch):
    _, home = _make(tmp_path)
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    seen = []
    real = Vault._move_into_place

    def _spy(staging, dest, overwrite):
        seen.append(signal.getsignal(signal.SIGHUP))
        real(staging, dest, overwrite)

    monkeypatch.setattr(Vault, "_move_into_place", staticmethod(_spy))
    try:
        assert main([*home, "restore", str(tmp_path / "out")]) == 0
    finally:
        signal.signal(signal.SIGHUP, previous)
    assert seen == [signal.SIG_IGN]


def test_leftover_staging_is_reported_and_kept(tmp_path, capsys):
    vault, home = _make(tmp_path)
    out = tmp_path / "out"
    stale = out / ".cvault-restore-old"
    stale.mkdir(parents=True)
    (stale / "secret").write_text("plain")
    assert main([*home, "restore", str(out)]) == 0
    assert "interrupted restore" in capsys.readouterr().err
    assert (stale / "secret").read_text() == "plain"
    assert "stale_staging" not in vault.restore(tmp_path / "clean")
