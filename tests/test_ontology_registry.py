"""Registry, schema-version and link-cardinality hardening for the Unity Ontology."""
import json

import pytest

from cumulus_vault.ontology import (
    LinkType, ObjectType, OntologyError, OntologyRegistry, PolicyError, SchemaError,
)


def test_metrics_and_actions_survive_reload(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 30, "algorithm": "inf512"})
    reg.grant_role("admin", "ontology_admin")  # role bindings must also survive reload
    reg2 = OntologyRegistry(p)
    assert reg2.compute_metric("rotation_age", "k1") == 30
    res = reg2.execute_action("rotate_key_metadata", "admin", "k1", {"new_age": 0})
    assert res["status"] == "committed"
    assert OntologyRegistry(p).get_object("KeyVersion", "k1")["rotation_age_days"] == 0


def test_reload_does_not_duplicate_seed_lineage(tmp_path):
    p = tmp_path / "o.json"
    n = len(OntologyRegistry(p).lineage_edges)
    assert len(OntologyRegistry(p).lineage_edges) == n


def test_undeclared_property_rejected_keeps_secret_values_out(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    with pytest.raises(SchemaError, match="undeclared"):
        reg.put_object("SecretMetadata", {"secret_name": "db", "version_count": 1, "value": "hunter2"})
    assert reg.get_object("SecretMetadata", "db") is None
    assert "hunter2" not in (tmp_path / "o.json").read_text()


def test_bool_is_not_an_int(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    with pytest.raises(SchemaError):
        reg.put_object("SecretMetadata", {"secret_name": "db", "version_count": True})
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 3})
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "admin", "k1", {"new_age": False})


def test_unknown_action_parameter_rejected(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 3})
    with pytest.raises(PolicyError, match="Unknown parameters"):
        reg.execute_action("rotate_key_metadata", "admin", "k1", {"new_age": 1, "sneaky": "x"})
    assert reg.audit_log == []


def test_bad_definitions_rejected(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    with pytest.raises(SchemaError):
        reg.register_object_type(ObjectType("X", "id", {"name": "str"}))  # pk not declared
    with pytest.raises(SchemaError):
        reg.register_object_type(ObjectType("X", "id", {"id": "uuid"}))  # unknown type
    with pytest.raises(SchemaError):
        reg.register_link_type(LinkType("bad", "Vault", "KeyVersion", "some-to-few"))
    assert "X" not in reg.object_types and "bad" not in reg.link_types


def test_schema_version_bump_recorded_and_persisted(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    assert reg.object_types["Vault"].schema_version == 1
    # identical re-registration: no bump
    reg.register_object_type(ObjectType("Vault", "vault_id", {"vault_id": "str", "name": "str", "created_at": "float"}))
    assert reg.object_types["Vault"].schema_version == 1 and reg.schema_history == []
    reg.register_object_type(ObjectType("Vault", "vault_id",
                                        {"vault_id": "str", "name": "str", "created_at": "float", "region": "str"}))
    assert reg.object_types["Vault"].schema_version == 2
    h = reg.schema_history[-1]
    assert (h["from_version"], h["to_version"], h["added"], h["removed"]) == (1, 2, ["region"], [])
    reg2 = OntologyRegistry(p)
    assert reg2.object_types["Vault"].schema_version == 2
    assert reg2.schema_history[-1]["added"] == ["region"]


def test_deprecation_blocks_new_writes_and_bumps_version(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    ot = reg.deprecate_object_type("AuditEvent")
    assert ot.deprecated and ot.schema_version == 2
    with pytest.raises(SchemaError, match="deprecated"):
        reg.put_object("AuditEvent", {"event_id": "e1", "action": "x", "timestamp": 1.0})
    with pytest.raises(SchemaError):
        reg.deprecate_object_type("Nope")


def test_many_to_one_enforced(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    reg.put_object("AccessPolicy", {"policy_id": "p1", "principal": "admin", "permissions": "r"})
    reg.put_object("AccessPolicy", {"policy_id": "p2", "principal": "ops", "permissions": "rw"})
    reg.put_object("Vault", {"vault_id": "v1", "name": "a", "created_at": 1.0})
    reg.put_object("Vault", {"vault_id": "v2", "name": "b", "created_at": 1.0})
    reg.link_objects("AccessPolicy-governs-Vault", "p1", "v1")
    reg.link_objects("AccessPolicy-governs-Vault", "p2", "v1")  # many policies -> one vault
    with pytest.raises(SchemaError, match="Many-to-one"):
        reg.link_objects("AccessPolicy-governs-Vault", "p1", "v2")


def test_duplicate_link_rejected_even_many_to_many(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    reg.register_object_type(ObjectType("Tag", "tag", {"tag": "str"}))
    reg.register_link_type(LinkType("Vault-tagged-Tag", "Vault", "Tag", "many-to-many"))
    reg.put_object("Vault", {"vault_id": "v1", "name": "a", "created_at": 1.0})
    reg.put_object("Tag", {"tag": "prod"})
    reg.link_objects("Vault-tagged-Tag", "v1", "prod")
    with pytest.raises(SchemaError, match="already exists"):
        reg.link_objects("Vault-tagged-Tag", "v1", "prod")
    assert len(reg.links) == 1


def test_save_is_atomic_and_leaves_no_temp_file(tmp_path, monkeypatch):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.put_object("Vault", {"vault_id": "v1", "name": "a", "created_at": 1.0})
    before = p.read_text()

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr("cumulus_vault.ontology.json.dump", boom)
    with pytest.raises(OSError):
        reg.put_object("Vault", {"vault_id": "v2", "name": "b", "created_at": 1.0})
    assert p.read_text() == before
    assert json.loads(before)["objects"]["Vault"]["v1"]["name"] == "a"
    assert not (tmp_path / "o.json.tmp").exists()


def test_deprecation_persists_and_is_idempotent_on_reload(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.deprecate_object_type("AuditEvent")
    again = OntologyRegistry(p)
    assert again.object_types["AuditEvent"].deprecated
    assert again.object_types["AuditEvent"].schema_version == 2
    with pytest.raises(SchemaError, match="deprecated"):
        again.put_object("AuditEvent", {"event_id": "e1"})


def test_identical_reregistration_keeps_version_and_history(tmp_path):
    import copy
    reg = OntologyRegistry(tmp_path / "o.json")
    ot = copy.deepcopy(reg.object_types["KeyVersion"])
    v, n = ot.schema_version, len(reg.schema_history)
    ot.schema_version = 99  # must be ignored when nothing else changed
    reg.register_object_type(ot)
    assert reg.object_types["KeyVersion"].schema_version == v
    assert len(reg.schema_history) == n


def test_link_unknown_type_and_missing_endpoints_rejected_and_not_persisted(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    with pytest.raises(SchemaError, match="not registered"):
        reg.link_objects("NoSuchLink", "a", "b")
    lt = next(iter(reg.link_types.values()))
    with pytest.raises(SchemaError, match="not found"):
        reg.link_objects(lt.name, "missing-src", "missing-tgt")
    assert reg.links == []
    assert OntologyRegistry(p).links == []


def test_unknown_metric_action_and_missing_targets_rejected(tmp_path):
    from cumulus_vault.ontology import OntologyError
    reg = OntologyRegistry(tmp_path / "o.json")
    with pytest.raises(OntologyError, match="not registered"):
        reg.compute_metric("nope", "x")
    metric = next(iter(reg.metric_definitions.values()))
    with pytest.raises(OntologyError, match="not found"):
        reg.compute_metric(metric.name, "missing-pk")
    with pytest.raises(PolicyError, match="not registered"):
        reg.execute_action("nope", "alice", "x", {})
    action = next(iter(reg.action_types.values()))
    with pytest.raises(PolicyError, match="not found"):
        reg.execute_action(action.name, "alice", "missing-pk", {}, dry_run=True)
    assert reg.verify_audit_log()


def test_put_object_missing_primary_key_rejected_and_not_persisted(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    with pytest.raises(SchemaError):
        reg.put_object("KeyVersion", {"rotation_age_days": 5, "algorithm": "inf512"})
    assert OntologyRegistry(p).search_objects("KeyVersion") == []


def test_put_object_unknown_type_rejected_and_not_persisted(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    with pytest.raises(Exception):
        reg.put_object("NoSuchType", {"id": "x"})
    assert OntologyRegistry(p).search_objects("Vault") == []


def test_link_type_unknown_endpoint_rejected_and_not_registered():
    reg = OntologyRegistry()
    with pytest.raises(SchemaError):
        reg.register_link_type(LinkType("ghost", "Vault", "NoSuchType", "one-to-many"))
    assert "ghost" not in reg.link_types


def test_metric_action_unknown_type_and_deprecate_unknown_rejected(tmp_path):
    from cumulus_vault.ontology import ActionType, MetricDefinition
    reg = OntologyRegistry(tmp_path / "o.json")
    with pytest.raises(SchemaError, match="not registered"):
        reg.register_metric(MetricDefinition("m", "Nope", "d", lambda o: 1))
    with pytest.raises(SchemaError, match="not registered"):
        reg.register_action(ActionType("a", "Nope", {}))
    with pytest.raises(SchemaError, match="not registered"):
        reg.deprecate_object_type("Nope")
    assert "m" not in reg.metric_definitions and "a" not in reg.action_types


def test_get_object_missing_returns_none_or_raises_consistently(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    try:
        r = reg.get_object("KeyVersion", "nope")
    except Exception as e:  # noqa: BLE001
        assert isinstance(e, (SchemaError, KeyError))
    else:
        assert not r


def test_metric_errors_unknown_metric_agg_and_object():
    from cumulus_vault.ontology import OntologyError
    reg = OntologyRegistry()
    with pytest.raises(OntologyError, match="not registered"):
        reg.aggregate_metric("nope")
    with pytest.raises(OntologyError, match="not registered"):
        reg.compute_metric("nope", "k")
    with pytest.raises(SchemaError, match="Unknown aggregation"):
        reg.aggregate_metric("rotation_age", agg="median")
    with pytest.raises(OntologyError, match="not found"):
        reg.compute_metric("rotation_age", "missing")


def test_unknown_cardinality_rejected_and_not_persisted(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    with pytest.raises(SchemaError, match="cardinality"):
        reg.register_link_type(LinkType("bad_card", "Vault", "AuditEvent", "many-to-lots"))
    assert "bad_card" not in reg.link_types
    assert "bad_card" not in OntologyRegistry(p).link_types


def test_impact_and_upstream_for_unknown_node_are_empty_and_depth_limited():
    reg = OntologyRegistry()
    assert reg.impact_analysis("no.such.node") == []
    assert reg.upstream_lineage("no.such.node") == []
    reg.add_lineage("src_a", "etl1", "mid_b")
    reg.add_lineage("mid_b", "etl2", "out_c")
    assert [r["node"] for r in reg.impact_report("src_a")] == ["mid_b", "out_c"]
    assert [r["node"] for r in reg.impact_report("src_a", max_depth=1)] == ["mid_b"]
    assert reg.impact_report("src_a", max_depth=0) == []
    assert [r["node"] for r in reg.upstream_lineage("out_c")] == ["mid_b", "src_a"]


def test_dry_run_leaves_audit_log_and_state_unchanged_and_revoked_role_denied(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.put_object("KeyVersion", {"key_id": "k9", "rotation_age_days": 5, "algorithm": "inf512"})
    reg.grant_role("admin", "ontology_admin")
    before = len(reg.audit_log)
    res = reg.execute_action("rotate_key_metadata", "admin", "k9", {"new_age": 0}, dry_run=True)
    assert res["status"] != "committed"
    assert len(reg.audit_log) == before
    assert reg.get_object("KeyVersion", "k9")["rotation_age_days"] == 5
    reg.revoke_role("admin", "ontology_admin")
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "admin", "k9", {"new_age": 0})
    assert reg.verify_audit_log()


def test_put_object_same_pk_overwrites_single_row_and_persists(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.put_object("KeyVersion", {"key_id": "kx", "rotation_age_days": 5, "algorithm": "inf512"})
    reg.put_object("KeyVersion", {"key_id": "kx", "rotation_age_days": 9, "algorithm": "inf512"})
    assert len(reg.objects["KeyVersion"]) == 1
    assert OntologyRegistry(p).get_object("KeyVersion", "kx")["rotation_age_days"] == 9


def test_reload_twice_keeps_object_and_role_state_stable(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.put_object("KeyVersion", {"key_id": "k9", "rotation_age_days": 5, "algorithm": "inf512"})
    reg.grant_role("ops", "ontology_admin")
    a = OntologyRegistry(p)
    b = OntologyRegistry(a.path if hasattr(a, "path") else p)
    assert a.get_object("KeyVersion", "k9") == b.get_object("KeyVersion", "k9")
    assert len(a.lineage_edges) == len(b.lineage_edges)


def test_audit_log_tamper_and_deletion_detected_after_reload(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    reg.put_object("KeyVersion", {"key_id": "k9", "rotation_age_days": 5, "algorithm": "inf512"})
    reg.grant_role("admin", "ontology_admin")
    reg.execute_action("rotate_key_metadata", "admin", "k9", {"new_age": 0})
    reg.execute_action("rotate_key_metadata", "admin", "k9", {"new_age": 1})
    assert len(reg.audit_log) >= 2 and reg.verify_audit_log()
    first = reg.audit_log[0]["principal"]
    reg.audit_log[0]["principal"] = "mallory"
    assert not reg.verify_audit_log()
    reg.audit_log[0]["principal"] = first
    assert reg.verify_audit_log()
    del reg.audit_log[0]
    assert not reg.verify_audit_log()


def test_compute_metric_unknown_metric_and_missing_object_raise(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    with pytest.raises(OntologyError):
        reg.compute_metric("no_such_metric", "k1")
    with pytest.raises(OntologyError):
        reg.compute_metric("rotation_age", "missing-key")


def test_invalid_reregistration_leaves_type_and_file_untouched(tmp_path):
    p = tmp_path / "o.json"
    reg = OntologyRegistry(p)
    before_file = p.read_bytes()
    before = reg.object_types["Vault"]
    bad = ObjectType("Vault", "missing_pk", dict(before.properties))
    with pytest.raises(SchemaError):
        reg.register_object_type(bad)
    assert reg.object_types["Vault"] is before
    assert reg.schema_history == []
    assert p.read_bytes() == before_file
