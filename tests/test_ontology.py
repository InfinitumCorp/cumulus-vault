"""Tests for Unity Ontology layer."""
import pytest
from pathlib import Path
from cumulus_vault.ontology import OntologyRegistry, ObjectType, LinkType, MetricDefinition, ActionType, SchemaError, PolicyError


def test_ontology_seeded_domain(tmp_path):
    reg = OntologyRegistry(tmp_path / "ontology.json")
    assert "Vault" in reg.object_types
    assert "SecretMetadata" in reg.object_types
    assert "KeyVersion" in reg.object_types
    assert "AccessPolicy" in reg.object_types
    assert "AuditEvent" in reg.object_types

    # Put and get object
    reg.put_object("Vault", {"vault_id": "v1", "name": "ProdVault", "created_at": 1000.0})
    obj = reg.get_object("Vault", "v1")
    assert obj is not None
    assert obj["name"] == "ProdVault"

    # Schema validation failure
    with pytest.raises(SchemaError):
        reg.put_object("Vault", {"vault_id": "v2", "created_at": "not-a-float"})


def test_ontology_links_and_cardinality(tmp_path):
    reg = OntologyRegistry(tmp_path / "ontology.json")
    reg.put_object("Vault", {"vault_id": "v1", "name": "Vault1", "created_at": 1.0})
    reg.put_object("SecretMetadata", {"secret_name": "db_pass", "version_count": 2, "status": "active"})

    link = reg.link_objects("Vault-contains-SecretMetadata", "v1", "db_pass")
    assert link["source_pk"] == "v1"
    assert link["target_pk"] == "db_pass"

    # Cardinality violation: trying to link same secret to another vault in one-to-many
    reg.put_object("Vault", {"vault_id": "v2", "name": "Vault2", "created_at": 1.0})
    with pytest.raises(SchemaError):
        reg.link_objects("Vault-contains-SecretMetadata", "v2", "db_pass")


def test_ontology_metrics_and_lineage(tmp_path):
    reg = OntologyRegistry(tmp_path / "ontology.json")
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 45, "algorithm": "inf512"})

    age = reg.compute_metric("rotation_age", "k1")
    assert age == 45

    # Lineage & Impact analysis
    impacts = reg.impact_analysis("Vault")
    assert "SecretMetadata" in impacts


def test_ontology_actions_audit_and_dry_run(tmp_path):
    reg = OntologyRegistry(tmp_path / "ontology.json")
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 10, "algorithm": "inf512"})
    reg.grant_role("admin_user", "ontology_admin")  # explicit RBAC binding (no name-based trust)

    # Dry-run
    preview = reg.execute_action("rotate_key_metadata", "admin_user", "k1", {"new_age": 0}, dry_run=True)
    assert preview["status"] == "simulated"
    # Value should not have changed yet
    assert reg.get_object("KeyVersion", "k1")["rotation_age_days"] == 10

    # Committed execution
    res = reg.execute_action("rotate_key_metadata", "admin_user", "k1", {"new_age": 0}, dry_run=False)
    assert res["status"] == "committed"
    assert reg.get_object("KeyVersion", "k1")["rotation_age_days"] == 0

    # Audit log verification
    assert reg.verify_audit_log() is True

    # Policy denial for non-admin
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "regular_user", "k1", {"new_age": 5}, dry_run=False)


def test_ontology_search_and_traversal(tmp_path):
    reg = OntologyRegistry(tmp_path / "ontology.json")
    reg.put_object("Vault", {"vault_id": "v1", "name": "Prod", "created_at": 100.0})
    reg.put_object("Vault", {"vault_id": "v2", "name": "Test", "created_at": 200.0})

    results = reg.search_objects("Vault", {"name": "Prod"})
    assert len(results) == 1
    assert results[0]["vault_id"] == "v1"

    # Traversal
    reg.put_object("SecretMetadata", {"secret_name": "s1", "version_count": 1, "status": "active"})
    reg.link_objects("Vault-contains-SecretMetadata", "v1", "s1")

    neighbors = reg.traverse_links("Vault", "v1", depth=1)
    assert len(neighbors) == 1
    assert neighbors[0]["secret_name"] == "s1"


def test_ontology_persistence_roundtrip(tmp_path):
    p = tmp_path / "ontology_persist.json"
    reg1 = OntologyRegistry(p)
    reg1.put_object("Vault", {"vault_id": "v99", "name": "PersistentVault", "created_at": 123.4})

    reg2 = OntologyRegistry(p)
    obj = reg2.get_object("Vault", "v99")
    assert obj is not None
    assert obj["name"] == "PersistentVault"


def test_traverse_links_depth_is_bounded():
    import pytest
    from cumulus_vault.ontology import MAX_TRAVERSAL_DEPTH, SchemaError
    reg = OntologyRegistry()
    with pytest.raises(SchemaError):
        reg.traverse_links("Vault", "v1", depth=MAX_TRAVERSAL_DEPTH + 1)


def test_audit_log_tamper_and_malformed_entries_detected(tmp_path):
    reg = OntologyRegistry(tmp_path / "ontology.json")
    reg.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 10, "algorithm": "inf512"})
    reg.grant_role("admin_user", "ontology_admin")
    reg.execute_action("rotate_key_metadata", "admin_user", "k1", {"new_age": 0})
    reg.execute_action("rotate_key_metadata", "admin_user", "k1", {"new_age": 1})
    assert reg.verify_audit_log() is True
    # Dropping the first entry breaks the chain
    saved = list(reg.audit_log)
    reg.audit_log = saved[1:]
    assert reg.verify_audit_log() is False
    # Edited field breaks the hash
    edited = [dict(e) for e in saved]
    edited[-1]["principal"] = "mallory"
    reg.audit_log = edited
    assert reg.verify_audit_log() is False
    # Malformed entries return False instead of raising
    for bad in ({"hash": "x"}, {"prev_hash": "0" * 64}, "junk"):
        reg.audit_log = [bad]
        assert reg.verify_audit_log() is False
