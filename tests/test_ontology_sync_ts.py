from cumulus_vault.ontology_sync import _entry_ts


def test_entry_ts_accepts_ints_only():
    assert _entry_ts({"created_at": 5}) == 5.0
    assert _entry_ts({"created_at": True}) is None
    assert _entry_ts({"created_at": "5"}) is None
    assert _entry_ts({"created_at": 1.5}) is None
    assert _entry_ts({}) is None
