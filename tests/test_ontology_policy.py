"""RBAC/ABAC policy layer for the Unity Ontology: roles, vault-scoped AccessPolicy
grants, privilege-escalation guard, row- and column-level reads."""
import pytest

from cumulus_vault.ontology import OntologyRegistry, PolicyError


@pytest.fixture
def reg(tmp_path):
    r = OntologyRegistry(tmp_path / "o.json")
    for vid in ("v1", "v2"):
        r.put_object("Vault", {"vault_id": vid, "name": vid, "created_at": 1.0})
    r.put_object("SecretMetadata", {"secret_name": "db", "version_count": 1, "status": "active"})
    r.put_object("SecretMetadata", {"secret_name": "api", "version_count": 1, "status": "active"})
    r.put_object("KeyVersion", {"key_id": "k1", "rotation_age_days": 90, "algorithm": "inf512"})
    r.put_object("KeyVersion", {"key_id": "k2", "rotation_age_days": 10, "algorithm": "inf512"})
    r.link_objects("Vault-contains-SecretMetadata", "v1", "db")
    r.link_objects("Vault-contains-SecretMetadata", "v2", "api")
    r.link_objects("SecretMetadata-has-KeyVersion", "db", "k1")
    r.link_objects("SecretMetadata-has-KeyVersion", "api", "k2")
    r.put_object("AccessPolicy", {"policy_id": "p-alice", "principal": "alice", "permissions": "read,rotate"})
    r.put_object("AccessPolicy", {"policy_id": "p-bob", "principal": "bob", "permissions": "read"})
    r.put_object("AccessPolicy", {"policy_id": "p-carol", "principal": "carol", "permissions": "read grant"})
    for pid in ("p-alice", "p-bob", "p-carol"):
        r.link_objects("AccessPolicy-governs-Vault", pid, "v1")
    return r


def test_name_containing_admin_is_not_trusted(reg):
    for who in ("admin", "admin_user", "notadmin"):
        with pytest.raises(PolicyError, match="lacks 'rotate'"):
            reg.execute_action("rotate_key_metadata", who, "k1", {"new_age": 0})
    assert reg.get_object("KeyVersion", "k1")["rotation_age_days"] == 90
    assert reg.audit_log == []


def test_vault_scoped_abac_grant(reg):
    res = reg.execute_action("rotate_key_metadata", "alice", "k1", {"new_age": 0})
    assert res["status"] == "committed"
    # alice's policy governs v1 only; k2 lives in v2
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "alice", "k2", {"new_age": 0})
    # bob may read but not rotate, not even as a dry-run
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "bob", "k1", {"new_age": 1}, dry_run=True)
    assert reg.verify_audit_log()


def test_roles_are_global_persisted_and_audited(reg, tmp_path):
    reg.grant_role("ops", "key_operator", granted_by="root")
    assert reg.execute_action("rotate_key_metadata", "ops", "k2", {"new_age": 1})["status"] == "committed"
    entry = [e for e in reg.audit_log if e["action"] == "grant_role"][0]
    assert entry["principal"] == "root" and entry["parameters"] == {"role": "key_operator"}
    again = OntologyRegistry(tmp_path / "o.json")
    assert again.role_bindings == {"ops": ["key_operator"]}
    again.revoke_role("ops", "key_operator")
    with pytest.raises(PolicyError):
        again.execute_action("rotate_key_metadata", "ops", "k2", {"new_age": 2})
    assert again.verify_audit_log()
    with pytest.raises(PolicyError, match="Unknown role"):
        again.grant_role("ops", "god")


def test_grant_cannot_escalate_privileges(reg):
    # carol holds read+grant on v1: she can hand out read but not rotate/admin
    reg.execute_action("grant_access", "carol", "p-bob", {"new_perms": "read"})
    with pytest.raises(PolicyError, match="Policy access denied"):
        reg.execute_action("grant_access", "carol", "p-bob", {"new_perms": "read,admin"})
    with pytest.raises(PolicyError, match="Precondition"):
        reg.execute_action("grant_access", "carol", "p-bob", {"new_perms": "read,superpower"})
    assert reg.get_object("AccessPolicy", "p-bob")["permissions"] == "read"
    # revoke needs the 'revoke' token
    with pytest.raises(PolicyError):
        reg.execute_action("revoke_access", "carol", "p-alice", {})
    reg.grant_role("sec", "access_admin")
    reg.execute_action("revoke_access", "sec", "p-alice", {})
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "alice", "k1", {"new_age": 0})


def test_access_count_counts_permission_tokens(reg):
    assert reg.compute_metric("access_count", "p-alice") == 2
    assert reg.compute_metric("access_count", "p-bob") == 1
    reg.put_object("AccessPolicy", {"policy_id": "p-x", "principal": "x", "permissions": "read, bogus ,admin"})
    assert reg.compute_metric("access_count", "p-x") == 2


def test_row_level_read_and_secure_search(reg):
    assert reg.read_object("bob", "KeyVersion", "k1")["key_id"] == "k1"
    with pytest.raises(PolicyError):
        reg.read_object("bob", "KeyVersion", "k2")
    rows = reg.secure_search("bob", "KeyVersion")
    assert [r["key_id"] for r in rows] == ["k1"]
    assert reg.secure_search("mallory", "KeyVersion") == []
    reg.grant_role("aud", "auditor")
    assert {r["key_id"] for r in reg.secure_search("aud", "KeyVersion")} == {"k1", "k2"}


def test_column_level_mask_and_no_probe_through_filters(reg):
    seen = reg.read_object("bob", "AccessPolicy", "p-alice")
    assert "permissions" not in seen and seen["_masked"] == ["permissions"]
    with pytest.raises(PolicyError, match="policy-protected"):
        reg.secure_search("bob", "AccessPolicy", {"permissions": {"contains": "rotate"}})
    with pytest.raises(PolicyError, match="policy-protected"):
        reg.secure_search("bob", "AccessPolicy", sort_by="permissions")
    reg.grant_role("root", "ontology_admin")
    full = reg.read_object("root", "AccessPolicy", "p-alice")
    assert full["permissions"] == "read,rotate" and "_masked" not in full
    assert len(reg.secure_search("root", "AccessPolicy", {"permissions": {"contains": "rotate"}})) == 1


def test_action_validation_errors_leave_audit_log_untouched(reg):
    before = len(reg.audit_log)
    with pytest.raises(PolicyError):
        reg.execute_action("no_such_action", "alice", "k1", {})
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "alice", "missing-key", {"new_age": 0})
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "alice", "k1", {})
    res = reg.execute_action("rotate_key_metadata", "alice", "k1", {"new_age": 0}, dry_run=True)
    assert res["status"] == "simulated"
    assert len(reg.audit_log) == before


def test_role_grant_revoke_idempotent_and_audited(reg):
    n0 = len(reg.audit_log)
    reg.grant_role("ops2", "key_operator")
    reg.grant_role("ops2", "key_operator")  # idempotent: no second audit entry
    assert len(reg.audit_log) == n0 + 1
    with pytest.raises(PolicyError):
        reg.grant_role("ops2", "no_such_role")
    with pytest.raises(PolicyError):
        reg.grant_role("", "key_operator")
    reg.revoke_role("ops2", "key_operator")
    reg.revoke_role("ops2", "key_operator")  # no-op
    assert "ops2" not in reg.role_bindings
    assert len(reg.audit_log) == n0 + 2
    assert reg.verify_audit_log()


def test_unknown_principal_denied_read_and_action(reg):
    with pytest.raises(PolicyError):
        reg.read_object("nobody", "KeyVersion", "k1")
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "nobody", "k1", {"new_age": 0})


def test_cross_vault_rotate_denied_and_unaudited(reg):
    with pytest.raises(PolicyError):
        reg.execute_action("rotate_key_metadata", "alice", "k2", {"new_age": 0})
    assert reg.get_object("KeyVersion", "k2")["rotation_age_days"] == 10
    assert reg.audit_log == []


def test_revoked_role_persists_across_reload(reg, tmp_path):
    reg.grant_role("ops3", "key_operator")
    reg.revoke_role("ops3", "key_operator")
    again = OntologyRegistry(tmp_path / "o.json")
    assert "ops3" not in again.role_bindings
    with pytest.raises(PolicyError):
        again.execute_action("rotate_key_metadata", "ops3", "k2", {"new_age": 1})
    assert again.verify_audit_log()
