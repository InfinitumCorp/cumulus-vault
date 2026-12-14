"""A restore that fails while moving files into place must leave the destination as it was."""
import os

import pytest

from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault

NAMES = ("a", "b", "c")


def _staged(tmp_path, existing=()):
    staging, dest = tmp_path / "staging", tmp_path / "dest"
    staging.mkdir()
    dest.mkdir()
    for name in NAMES:
        (staging / name).write_text(f"new {name}")
    for name in existing:
        (dest / name).write_text(f"old {name}")
    return staging, dest


def _fail_on_call(monkeypatch, number, error, after=False):
    """Make the ``number``-th ``os.replace`` raise, before or after doing the move."""
    real = os.replace
    calls = []

    def _replace(src, dst):
        calls.append((src, dst))
        if len(calls) != number:
            return real(src, dst)
        if after:
            real(src, dst)
        raise error

    monkeypatch.setattr(os, "replace", _replace)


def _contents(path):
    return {p.name: p.read_text() for p in path.iterdir()}


@pytest.mark.parametrize("number", [1, 2, 3])
@pytest.mark.parametrize("after", [False, True])
def test_failed_move_leaves_empty_destination(tmp_path, monkeypatch, number, after):
    staging, dest = _staged(tmp_path)
    _fail_on_call(monkeypatch, number, PermissionError("denied"), after)
    with pytest.raises(PermissionError):
        Vault._move_into_place(staging, dest, False)
    assert _contents(dest) == {}


# 3 moves of existing paths aside, then 3 moves into place
@pytest.mark.parametrize("number", range(1, 7))
@pytest.mark.parametrize("after", [False, True])
def test_failed_overwrite_puts_originals_back(tmp_path, monkeypatch, number, after):
    staging, dest = _staged(tmp_path, existing=NAMES)
    _fail_on_call(monkeypatch, number, PermissionError("denied"), after)
    with pytest.raises(PermissionError):
        Vault._move_into_place(staging, dest, True)
    assert _contents(dest) == {n: f"old {n}" for n in NAMES}


def test_termination_during_move_puts_originals_back(tmp_path, monkeypatch):
    staging, dest = _staged(tmp_path, existing=NAMES)
    _fail_on_call(monkeypatch, 5, SystemExit(143), after=True)
    with pytest.raises(SystemExit):
        Vault._move_into_place(staging, dest, True)
    assert _contents(dest) == {n: f"old {n}" for n in NAMES}


def test_originals_that_cannot_be_put_back_are_named(tmp_path, monkeypatch):
    staging, dest = _staged(tmp_path, existing=NAMES)
    real = os.replace
    calls = []

    def _replace(src, dst):
        calls.append(src)
        if len(calls) >= 3:  # the third move and every attempt to undo fail
            raise PermissionError("denied")
        return real(src, dst)

    monkeypatch.setattr(os, "replace", _replace)
    with pytest.raises(RuntimeError) as exc:
        Vault._move_into_place(staging, dest, True)
    (keep,) = dest.glob(".cvault-replaced-*")
    assert str(keep) in str(exc.value)
    assert _contents(keep) == {"a": "old a", "b": "old b"}  # nothing was lost


def test_failed_forced_restore_keeps_existing_files(tmp_path, monkeypatch):
    vault = Vault(tmp_path / "vault", LocalBackend(tmp_path / "vault" / "store"))
    vault.init()
    src = tmp_path / "src"
    src.mkdir()
    (src / "f").write_text("backed up")
    vault.backup(src)
    out = tmp_path / "out"
    (out / "src").mkdir(parents=True)
    (out / "src" / "f").write_text("current")
    _fail_on_call(monkeypatch, 2, PermissionError("denied"))  # moving the restored tree into place
    with pytest.raises(PermissionError):
        vault.restore(out, overwrite=True)
    assert [p.name for p in out.iterdir()] == ["src"]
    assert (out / "src" / "f").read_text() == "current"
