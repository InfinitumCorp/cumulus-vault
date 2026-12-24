"""Query engine: operator filters, sort/paging, multi-hop paths and group-by metric aggregation."""
import pytest

from cumulus_vault.ontology import OntologyError, OntologyRegistry, SchemaError


@pytest.fixture
def reg(tmp_path):
    r = OntologyRegistry(tmp_path / "o.json")
    r.put_object("Vault", {"vault_id": "v1", "name": "Prod", "created_at": 1.0})
    r.put_object("Vault", {"vault_id": "v2", "name": "Dev", "created_at": 2.0})
    for name, vault in (("db", "v1"), ("api", "v1"), ("ci", "v2")):
        r.put_object("SecretMetadata", {"secret_name": name, "version_count": 1, "status": "active"})
        r.link_objects("Vault-contains-SecretMetadata", vault, name)
    for kid, age, secret, alg in (("k1", 10, "db", "inf512"), ("k2", 50, "db", "inf256"),
                                  ("k3", 100, "api", "inf512"), ("k4", 7, "ci", "inf512")):
        r.put_object("KeyVersion", {"key_id": kid, "rotation_age_days": age, "algorithm": alg})
        r.link_objects("SecretMetadata-has-KeyVersion", secret, kid)
    r.put_object("AccessPolicy", {"policy_id": "p1", "principal": "alice", "permissions": "read"})
    r.link_objects("AccessPolicy-governs-Vault", "p1", "v1")
    return r


def _ids(objs, pk="key_id"):
    return [o[pk] for o in objs]


def test_operator_filters(reg):
    assert sorted(_ids(reg.search_objects("KeyVersion", {"rotation_age_days": {"gte": 50}}))) == ["k2", "k3"]
    assert sorted(_ids(reg.search_objects("KeyVersion", {"rotation_age_days": {"gt": 7, "lt": 100}}))) == ["k1", "k2"]
    assert _ids(reg.search_objects("KeyVersion", {"algorithm": "inf256"})) == ["k2"]
    assert sorted(_ids(reg.search_objects("KeyVersion", {"key_id": {"in": ["k1", "k4", "zz"]}}))) == ["k1", "k4"]
    assert sorted(_ids(reg.search_objects("KeyVersion", {"algorithm": {"ne": "inf512"}}))) == ["k2"]
    assert _ids(reg.search_objects("SecretMetadata", {"secret_name": {"prefix": "d"}}), "secret_name") == ["db"]
    assert _ids(reg.search_objects("Vault", {"name": {"contains": "ro"}}), "vault_id") == ["v1"]
    # legacy plain-equality form still works
    assert _ids(reg.search_objects("Vault", {"name": "Prod"}), "vault_id") == ["v1"]


def test_filter_validation(reg):
    with pytest.raises(SchemaError, match="Unknown property"):
        reg.search_objects("KeyVersion", {"secret_value": "x"})
    with pytest.raises(SchemaError, match="operator"):
        reg.search_objects("KeyVersion", {"rotation_age_days": {"regex": ".*"}})
    with pytest.raises(SchemaError, match="list operand"):
        reg.search_objects("KeyVersion", {"key_id": {"in": "k1"}})
    with pytest.raises(SchemaError, match="Cannot compare"):
        reg.search_objects("KeyVersion", {"rotation_age_days": {"gt": "ten"}})
    with pytest.raises(SchemaError, match="not registered"):
        reg.search_objects("Nope")


def test_sort_and_paging(reg):
    asc = _ids(reg.search_objects("KeyVersion", sort_by="rotation_age_days"))
    assert asc == ["k4", "k1", "k2", "k3"]
    desc = _ids(reg.search_objects("KeyVersion", sort_by="rotation_age_days", descending=True, limit=2))
    assert desc == ["k3", "k2"]
    page2 = _ids(reg.search_objects("KeyVersion", sort_by="rotation_age_days", limit=2, offset=2))
    assert page2 == ["k2", "k3"]
    with pytest.raises(SchemaError):
        reg.search_objects("KeyVersion", sort_by="bogus")
    with pytest.raises(SchemaError):
        reg.search_objects("KeyVersion", limit=-1)


def test_find_paths_multi_hop(reg):
    paths = reg.find_paths("AccessPolicy", "p1", "KeyVersion", "k2", max_depth=3)
    assert len(paths) == 1
    hops = paths[0]
    assert [h["link_type"] for h in hops] == [
        "AccessPolicy-governs-Vault", "Vault-contains-SecretMetadata", "SecretMetadata-has-KeyVersion"]
    assert [h["direction"] for h in hops] == ["out", "out", "out"]
    assert hops[-1]["to"] == {"type": "KeyVersion", "pk": "k2"}
    # depth limit is respected
    assert reg.find_paths("AccessPolicy", "p1", "KeyVersion", "k2", max_depth=2) == []
    # outbound-only cannot climb from a key back up to its vault
    assert reg.find_paths("KeyVersion", "k1", "Vault", "v1", direction="out") == []
    up = reg.find_paths("KeyVersion", "k1", "Vault", "v1", direction="in")
    assert [h["direction"] for h in up[0]] == ["in", "in"]
    # sibling keys connect via their shared secret, shortest first
    sib = reg.find_paths("KeyVersion", "k1", "KeyVersion", "k3", max_depth=4)
    assert len(sib[0]) == 4
    assert all(len(a) <= len(b) for a, b in zip(sib, sib[1:]))
    # no path across vaults within the link-type restriction
    assert reg.find_paths("KeyVersion", "k1", "KeyVersion", "k4", max_depth=6,
                          link_types=["SecretMetadata-has-KeyVersion"]) == []


def test_find_paths_validation(reg):
    with pytest.raises(SchemaError):
        reg.find_paths("Vault", "v1", "Vault", "v2", max_depth=0)
    with pytest.raises(SchemaError):
        reg.find_paths("Vault", "v1", "Vault", "v2", max_depth=99)
    with pytest.raises(SchemaError, match="not found"):
        reg.find_paths("Vault", "v1", "Vault", "missing")
    with pytest.raises(SchemaError, match="Unknown link type"):
        reg.find_paths("Vault", "v1", "Vault", "v2", link_types=["nope"])
    with pytest.raises(SchemaError):
        reg.find_paths("Vault", "v1", "Vault", "v2", direction="sideways")


def test_find_paths_max_paths_cap(reg):
    assert len(reg.find_paths("KeyVersion", "k1", "KeyVersion", "k3", max_depth=6, max_paths=1)) == 1


def test_aggregate_metric_group_by(reg):
    assert reg.aggregate_metric("rotation_age") == {"_all": 167}
    assert reg.aggregate_metric("rotation_age", agg="max") == {"_all": 100}
    by_alg = reg.aggregate_metric("rotation_age", group_by="algorithm", agg="avg")
    assert by_alg == {"inf512": pytest.approx(39.0), "inf256": 50}
    per_secret = reg.aggregate_metric("rotation_age", group_by="link:SecretMetadata-has-KeyVersion", agg="max")
    assert per_secret == {"db": 50, "api": 100, "ci": 7}
    counts = reg.aggregate_metric("rotation_age", group_by="link:SecretMetadata-has-KeyVersion", agg="count")
    assert counts == {"db": 2, "api": 1, "ci": 1}
    stale = reg.aggregate_metric("rotation_age", agg="count", filters={"rotation_age_days": {"gt": 30}})
    assert stale == {"_all": 2}


def test_aggregate_metric_unlinked_bucket_and_validation(reg):
    reg.put_object("KeyVersion", {"key_id": "k9", "rotation_age_days": 1, "algorithm": "inf512"})
    res = reg.aggregate_metric("rotation_age", group_by="link:SecretMetadata-has-KeyVersion", agg="sum")
    assert res[None] == 1
    with pytest.raises(OntologyError, match="not registered"):
        reg.aggregate_metric("nope")
    with pytest.raises(SchemaError, match="aggregation"):
        reg.aggregate_metric("rotation_age", agg="median")
    with pytest.raises(SchemaError, match="group_by"):
        reg.aggregate_metric("rotation_age", group_by="secret_value")
    with pytest.raises(SchemaError, match="does not touch"):
        reg.aggregate_metric("rotation_age", group_by="link:AccessPolicy-governs-Vault")


def test_query_results_survive_persistence_round_trip(reg, tmp_path):
    reg2 = OntologyRegistry(tmp_path / "o.json")
    assert reg2.aggregate_metric("rotation_age", group_by="link:SecretMetadata-has-KeyVersion", agg="max") == {
        "db": 50, "api": 100, "ci": 7}
    assert len(reg2.find_paths("AccessPolicy", "p1", "KeyVersion", "k3")) == 1


def test_traverse_links_depth_limits(reg):
    one = reg.traverse_links("Vault", "v1", depth=1)
    two = reg.traverse_links("Vault", "v1", depth=2)
    assert len(two) >= len(one) >= 1
    assert reg.traverse_links("Vault", "v1", "Vault-contains-SecretMetadata", depth=1) is not None


def test_find_paths_direction_and_link_type_filter(reg):
    # Vault -> SecretMetadata is an "out" hop of Vault-contains-SecretMetadata.
    out = reg.find_paths("Vault", "v1", "SecretMetadata", "db", max_depth=1, direction="out")
    assert len(out) == 1 and out[0][0]["direction"] == "out"
    assert reg.find_paths("Vault", "v1", "SecretMetadata", "db", max_depth=1, direction="in") == []
    back = reg.find_paths("SecretMetadata", "db", "Vault", "v1", max_depth=1, direction="in")
    assert len(back) == 1 and back[0][0]["direction"] == "in"
    only = reg.find_paths("Vault", "v1", "KeyVersion", "k1", max_depth=3,
                          link_types=["SecretMetadata-has-KeyVersion"])
    assert only == []
    full = reg.find_paths("Vault", "v1", "KeyVersion", "k1", max_depth=3)
    assert full and len(full[0]) == 2


def test_aggregate_metric_min_and_row_predicate(reg):
    assert reg.aggregate_metric("rotation_age", agg="min") == {"_all": 7}
    only_inf512 = reg.aggregate_metric("rotation_age", agg="count",
                                       row_predicate=lambda o: o["algorithm"] == "inf512")
    assert only_inf512 == {"_all": 3}
    assert reg.aggregate_metric("rotation_age", agg="sum", row_predicate=lambda o: False) == {}


def test_search_paging_edge_cases(reg):
    assert reg.search_objects("KeyVersion", limit=0) == []
    assert reg.search_objects("KeyVersion", offset=99) == []
    with pytest.raises(SchemaError):
        reg.search_objects("KeyVersion", offset=-1)
    with pytest.raises(SchemaError):
        reg.search_objects("Nope")
    assert len(reg.search_objects("KeyVersion", limit=None, offset=1)) == 3


def test_find_paths_same_endpoint_and_depth_cap(reg):
    from cumulus_vault.ontology import MAX_TRAVERSAL_DEPTH
    # simple paths never revisit the start, so source == target yields no path
    assert reg.find_paths("Vault", "v1", "Vault", "v1", max_depth=3) == []
    with pytest.raises(SchemaError):
        reg.find_paths("Vault", "v1", "KeyVersion", "k1", max_depth=MAX_TRAVERSAL_DEPTH + 1)


def test_sort_missing_values_last_both_directions(reg):
    reg.put_object("KeyVersion", {"key_id": "k5", "algorithm": "inf512"})  # no rotation_age_days
    asc = _ids(reg.search_objects("KeyVersion", sort_by="rotation_age_days"))
    desc = _ids(reg.search_objects("KeyVersion", sort_by="rotation_age_days", descending=True))
    assert asc[-1] == "k5" and desc[-1] == "k5"
    assert asc[:4] == ["k4", "k1", "k2", "k3"]
    with pytest.raises(SchemaError):
        reg.search_objects("KeyVersion", sort_by="nope")


def test_paging_over_sorted_filtered_results(reg):
    page1 = _ids(reg.search_objects("KeyVersion", {"algorithm": "inf512"}, sort_by="rotation_age_days", limit=2))
    page2 = _ids(reg.search_objects("KeyVersion", {"algorithm": "inf512"}, sort_by="rotation_age_days", limit=2, offset=2))
    assert page1 == ["k4", "k1"] and page2 == ["k3"]
    assert reg.search_objects("KeyVersion", sort_by="rotation_age_days", offset=99) == []


def test_aggregate_unknown_agg_and_count_grouped(reg):
    name = next(iter(reg.metric_definitions))
    with pytest.raises(SchemaError):
        reg.aggregate_metric(name, agg="median")
    with pytest.raises(SchemaError):
        reg.aggregate_metric(name, group_by="link:SecretMetadata-has-KeyVersion", agg="median")


def test_search_unknown_type_and_negative_offset_rejected_or_empty(reg):
    with pytest.raises(OntologyError):
        reg.search_objects("NoSuchType")
    assert reg.search_objects("KeyVersion", {"algorithm": "nope"}) == []


def test_search_filter_no_match_returns_empty(reg):
    assert reg.search_objects("KeyVersion", {"rotation_age_days": {"gt": 10000}}) == []


def test_find_paths_link_type_filter_and_max_paths(reg):
    # Restricting to a link type that cannot bridge the endpoints yields no path.
    assert reg.find_paths("AccessPolicy", "p1", "KeyVersion", "k2", max_depth=3,
                          link_types=["SecretMetadata-has-KeyVersion"]) == []
    # Unknown link type is rejected.
    with pytest.raises(SchemaError):
        reg.find_paths("AccessPolicy", "p1", "Vault", "v1", link_types=["nope"])
    # max_paths caps the number of returned paths.
    got = reg.find_paths("AccessPolicy", "p1", "Vault", "v1", max_depth=3, max_paths=1)
    assert len(got) == 1


def test_traverse_links_depth_monotonic_and_unlinked_vault(reg):
    reg.put_object("Vault", {"vault_id": "v3", "name": "Empty", "created_at": 3.0})
    assert len(reg.traverse_links("Vault", "v3", depth=2)) == 0
    sizes = [len(reg.traverse_links("Vault", "v1", depth=d)) for d in (1, 2, 3)]
    assert sizes == sorted(sizes)
