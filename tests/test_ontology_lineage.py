"""Field/column-level lineage, provenance and impact analysis for the ontology."""
import pytest

from cumulus_vault.ontology import LineageError, OntologyRegistry


@pytest.fixture
def reg(tmp_path):
    return OntologyRegistry(tmp_path / "ontology.json")


def test_seed_has_field_level_lineage_into_metrics_and_agents(reg):
    report = {r["node"]: r for r in reg.impact_report("KeyVersion.rotation_age_days")}
    assert report["rotation_age"]["kind"] == "metric"
    assert report["rotation_age"]["depth"] == 1
    assert report["AI Agents"]["kind"] == "consumer"
    assert report["AI Agents"]["path"] == ["KeyVersion.rotation_age_days", "rotation_age", "AI Agents"]


def test_edges_carry_kinds_and_audit_timestamps(reg):
    edge = reg.add_lineage("billing_db.keys", "nightly ETL", "KeyVersion.algorithm", recorded_by="etl-bot")
    assert edge["upstream_kind"] == "source"
    assert edge["downstream_kind"] == "field"
    assert edge["recorded_by"] == "etl-bot"
    assert isinstance(edge["timestamp"], float) and edge["timestamp"] > 0


def test_field_lineage_rejects_undeclared_property(reg):
    with pytest.raises(LineageError):
        reg.add_field_lineage("KeyVersion", "secret_value", "leak", "Vault", "name")
    with pytest.raises(LineageError):
        reg.add_lineage("Vault.nonexistent", "x", "Dashboard")


def test_explicit_kind_must_match_ontology(reg):
    with pytest.raises(LineageError):
        reg.add_lineage("Vault", "x", "Dashboard", upstream_kind="source")
    with pytest.raises(LineageError):
        reg.add_lineage("ext", "x", "Dashboard", downstream_kind="bogus")


def test_rejects_self_loops_cycles_and_blank_names(reg):
    with pytest.raises(LineageError):
        reg.add_lineage("Vault", "x", "Vault")
    with pytest.raises(LineageError):
        reg.add_lineage("KeyVersion", "back-edge", "Vault")  # Vault -> SecretMetadata -> KeyVersion exists
    with pytest.raises(LineageError):
        reg.add_lineage("", "x", "Dashboard")
    with pytest.raises(LineageError):
        reg.add_lineage("a", "  ", "b")


def test_identical_edge_is_idempotent(reg):
    n = len(reg.lineage_edges)
    e1 = reg.add_lineage("a", "t", "b")
    e2 = reg.add_lineage("a", "t", "b")
    assert e1 is e2
    assert len(reg.lineage_edges) == n + 1


def test_object_impact_includes_its_fields_downstream(reg):
    impacted = reg.impact_analysis("KeyVersion")
    assert "rotation_age" in impacted and "AI Agents" in impacted


def test_field_impact_includes_whole_object_consumers_but_not_sibling_fields(reg):
    reg.add_field_lineage("Vault", "name", "display", "SecretMetadata", "status")
    impacted = reg.impact_analysis("Vault.created_at")
    assert "SecretMetadata" in impacted  # Vault (whole object) feeds SecretMetadata
    assert "SecretMetadata.status" not in impacted  # only Vault.name feeds that column
    assert "SecretMetadata.status" in reg.impact_analysis("Vault.name")


def test_impact_report_max_depth(reg):
    shallow = reg.impact_report("KeyVersion.rotation_age_days", max_depth=1)
    assert [r["node"] for r in shallow] == ["rotation_age"]
    assert reg.impact_report("Vault", max_depth=0) == []


def test_upstream_provenance(reg):
    prov = {r["node"]: r for r in reg.upstream_lineage("AI Agents")}
    assert prov["rotation_age"]["kind"] == "metric"
    assert prov["KeyVersion.rotation_age_days"]["kind"] == "field"
    assert prov["access_count"]["via"] == "Ontology agent query surface"


def test_lineage_round_trips_through_persistence(tmp_path):
    p = tmp_path / "ontology.json"
    reg = OntologyRegistry(p)
    reg.add_field_lineage("AccessPolicy", "principal", "policy compiler", "AuditEvent", "action", recorded_by="ci")
    again = OntologyRegistry(p)
    edge = again.lineage_edges[-1]
    assert edge["upstream"] == "AccessPolicy.principal" and edge["recorded_by"] == "ci"
    assert "AuditEvent.action" in again.impact_analysis("AccessPolicy.principal")
    # cycle protection still holds after reload
    with pytest.raises(LineageError):
        again.add_lineage("AuditEvent.action", "loop", "AccessPolicy.principal")


def test_legacy_edges_without_kinds_still_analyse(tmp_path):
    reg = OntologyRegistry(tmp_path / "o.json")
    reg.lineage_edges.append({"upstream": "Vault", "transformation": "legacy", "downstream": "Old Report"})
    report = {r["node"]: r for r in reg.impact_report("Vault")}
    assert report["Old Report"]["kind"] == "consumer"


def test_impact_report_non_positive_depth_is_empty_and_unknown_target_is_safe(reg):
    assert reg.impact_report("KeyVersion.rotation_age_days", max_depth=0) == []
    assert reg.impact_report("KeyVersion.rotation_age_days", max_depth=-3) == []
    assert reg.impact_report("no_such_node_xyz") == []


def test_upstream_lineage_unknown_target_is_empty(reg):
    assert reg.upstream_lineage("no_such_node") == []


def test_add_lineage_idempotent_and_rejects_self_loop_and_blank_transformation(reg):
    first = reg.add_lineage("ext_feed", "ingest", "Vault")
    n = len(reg.lineage_edges)
    assert reg.add_lineage("ext_feed", "ingest", "Vault") is first
    assert len(reg.lineage_edges) == n
    with pytest.raises(LineageError):
        reg.add_lineage("Vault", "noop", "Vault")
    with pytest.raises(LineageError):
        reg.add_lineage("ext_feed", "   ", "Vault")
