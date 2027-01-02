"""Agent surface for the Unity Ontology: tool descriptors, policy-enforced
dispatch, MCP JSON-RPC, and integration over a real localhost HTTP server."""
import json
import threading
import urllib.error
import urllib.request

import pytest

from cumulus_vault.ontology import OntologyRegistry
from cumulus_vault.ontology_agent import (
    AgentToolError,
    OntologyAgentSurface,
    TokenAuthenticator,
    create_server,
)

TOK_ALICE = "alice-token-0123456789abcdef"
TOK_ROOT = "root-token-0123456789abcdef00"
TOK_AUD = "auditor-token-0123456789abcd"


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
    r.link_objects("AccessPolicy-governs-Vault", "p-alice", "v1")
    r.grant_role("root", "ontology_admin")
    r.grant_role("aud", "auditor")
    return r


@pytest.fixture
def surface(reg):
    return OntologyAgentSurface(reg)


def test_descriptors_are_mcp_shaped(surface):
    tools = surface.list_tools()
    names = {t["name"] for t in tools}
    assert {"ontology_search", "ontology_action", "ontology_metric", "ontology_lineage"} <= names
    for t in tools:
        assert t["description"] and t["inputSchema"]["type"] == "object"
        assert t["inputSchema"]["additionalProperties"] is False
    tools[0]["name"] = "mutated"
    assert surface.list_tools()[0]["name"] != "mutated"


def test_describe_has_schema_but_no_rows(surface):
    d = surface.call_tool("alice", "ontology_describe")
    assert d["object_types"]["AccessPolicy"]["protected_columns"] == {"permissions": "admin"}
    assert d["metrics"]["access_count"]["protected_inputs"] == {"AccessPolicy.permissions": "admin"}
    assert d["actions"]["grant_access"]["required_permission"] == "grant"
    assert "k1" not in json.dumps(d)


def test_argument_validation(surface):
    with pytest.raises(AgentToolError, match="Missing required"):
        surface.call_tool("alice", "ontology_get_object", {"object_type": "KeyVersion"})
    with pytest.raises(AgentToolError, match="Unknown argument"):
        surface.call_tool("alice", "ontology_get_object", {"object_type": "KeyVersion", "pk": "k1", "x": 1})
    with pytest.raises(AgentToolError, match="type integer"):
        surface.call_tool("alice", "ontology_neighbours", {"object_type": "KeyVersion", "pk": "k1", "depth": True})
    with pytest.raises(AgentToolError, match="<= 6"):
        surface.call_tool("alice", "ontology_neighbours", {"object_type": "KeyVersion", "pk": "k1", "depth": 50})
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "no_such_tool", {})
    assert e.value.status == 404
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("", "ontology_describe", {})
    assert e.value.status == 401


def test_row_level_reads_and_traversal(surface):
    got = surface.call_tool("alice", "ontology_get_object", {"object_type": "KeyVersion", "pk": "k1"})
    assert got["rotation_age_days"] == 90
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_get_object", {"object_type": "KeyVersion", "pk": "k2"})
    assert e.value.status == 403
    rows = surface.call_tool("alice", "ontology_search", {"object_type": "KeyVersion"})
    assert [r["key_id"] for r in rows] == ["k1"]
    nb = surface.call_tool("alice", "ontology_neighbours", {"object_type": "KeyVersion", "pk": "k1", "depth": 3})
    seen = {(n["type"], n["pk"]) for n in nb}
    assert ("SecretMetadata", "db") in seen and ("Vault", "v1") in seen
    assert ("Vault", "v2") not in seen and ("KeyVersion", "k2") not in seen
    pol = [n for n in nb if n["type"] == "AccessPolicy"][0]["object"]
    assert "permissions" not in pol and pol["_masked"] == ["permissions"]
    paths = surface.call_tool("alice", "ontology_find_paths", {"source_type": "KeyVersion", "source_pk": "k1",
                                                               "target_type": "Vault", "target_pk": "v1"})
    assert len(paths[0]) == 2
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_find_paths", {"source_type": "KeyVersion", "source_pk": "k1",
                                                          "target_type": "Vault", "target_pk": "v2"})
    assert e.value.status == 403


def test_metric_lineage_column_guard_and_aggregation(surface, reg):
    assert surface.call_tool("alice", "ontology_metric", {"metric": "rotation_age", "pk": "k1"})["value"] == 90
    # access_count derives from the admin-only AccessPolicy.permissions column (via lineage).
    with pytest.raises(AgentToolError, match="policy-protected") as e:
        surface.call_tool("alice", "ontology_metric", {"metric": "access_count", "pk": "p-alice"})
    assert e.value.status == 403
    assert surface.call_tool("root", "ontology_metric", {"metric": "access_count", "pk": "p-alice"})["value"] == 2
    agg = surface.call_tool("alice", "ontology_aggregate", {"metric": "rotation_age", "agg": "sum"})
    assert agg["groups"] == [{"key": "_all", "value": 90}]  # k2 (vault v2) excluded
    agg = surface.call_tool("root", "ontology_aggregate", {"metric": "rotation_age", "agg": "sum",
                                                           "group_by": "link:SecretMetadata-has-KeyVersion"})
    assert {g["key"]: g["value"] for g in agg["groups"]} == {"db": 90, "api": 10}
    assert surface.call_tool("alice", "ontology_aggregate", {"metric": "access_count", "agg": "count"})["groups"] == []
    with pytest.raises(AgentToolError, match="filter/group denied"):
        surface.call_tool("alice", "ontology_aggregate", {"metric": "access_count", "group_by": "permissions"})


def test_lineage_tool(surface):
    impact = surface.call_tool("alice", "ontology_lineage", {"node": "KeyVersion.rotation_age_days"})
    assert "AI Agents" in [r["node"] for r in impact]
    up = surface.call_tool("alice", "ontology_lineage", {"node": "access_count", "direction": "upstream", "max_depth": 1})
    assert [r["node"] for r in up] == ["AccessPolicy.permissions"]


def test_actions_default_to_dry_run_and_are_audited(surface, reg):
    before = len(reg.audit_log)
    res = surface.call_tool("alice", "ontology_action", {"action": "rotate_key_metadata", "object_pk": "k1",
                                                         "parameters": {"new_age": 0}})
    assert res["status"] == "simulated"
    assert reg.get_object("KeyVersion", "k1")["rotation_age_days"] == 90 and len(reg.audit_log) == before
    res = surface.call_tool("alice", "ontology_action", {"action": "rotate_key_metadata", "object_pk": "k1",
                                                         "parameters": {"new_age": 0}, "dry_run": False})
    assert res["status"] == "committed" and reg.get_object("KeyVersion", "k1")["rotation_age_days"] == 0
    assert reg.audit_log[-1]["principal"] == "alice" and reg.verify_audit_log()
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_action", {"action": "grant_access", "object_pk": "p-alice",
                                                       "parameters": {"new_perms": "admin"}})
    assert e.value.status == 403
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_audit", {})
    assert e.value.status == 403
    audit = surface.call_tool("aud", "ontology_audit", {"limit": 1})
    assert audit["verified"] is True and audit["recent"][0]["action"] == "rotate_key_metadata"


def test_mcp_jsonrpc(surface):
    assert surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    init = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["capabilities"]["tools"] == {"listChanged": False}
    lst = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(lst["result"]["tools"]) == len(surface.list_tools())
    call = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "ontology_metric", "arguments": {"metric": "rotation_age", "pk": "k1"}}})
    assert call["result"]["isError"] is False and call["result"]["structuredContent"]["result"]["value"] == 90
    denied = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "name": "ontology_get_object", "arguments": {"object_type": "KeyVersion", "pk": "k2"}}})
    assert denied["result"]["isError"] is True and "lacks 'read'" in denied["result"]["content"][0]["text"]
    assert surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 5, "method": "nope"})["error"]["code"] == -32601
    assert surface.handle_jsonrpc("alice", {"id": 6})["error"]["code"] == -32600


def test_token_authenticator():
    with pytest.raises(ValueError):
        TokenAuthenticator({"short": "x"})
    a = TokenAuthenticator({TOK_ALICE: "alice"})
    assert a.principal_for("Bearer " + TOK_ALICE) == "alice"
    assert a.principal_for("Bearer " + TOK_ALICE + "x") is None
    assert a.principal_for("bearer " + TOK_ALICE) == "alice"  # scheme is case-insensitive
    assert a.principal_for("BEARER " + TOK_ALICE) == "alice"
    assert a.principal_for("Bearer") is None
    assert a.principal_for("Basic " + TOK_ALICE) is None
    assert a.principal_for(TOK_ALICE) is None and a.principal_for(None) is None


# ------------------------------------------------------ HTTP integration

@pytest.fixture
def http(reg):
    server = create_server(reg, {TOK_ALICE: "alice", TOK_ROOT: "root", TOK_AUD: "aud"})
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(method, path, body=None, token=TOK_ALICE, content_type="application/json"):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        req = urllib.request.Request(base + path, data=data, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        if data is not None:
            req.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    yield call
    server.shutdown()
    server.server_close()


def test_http_auth_and_routes(http):
    assert http("GET", "/v1/ontology/tools", token=None)[0] == 401
    assert http("GET", "/v1/ontology/tools", token="wrong-token-0123456789abcdef")[0] == 401
    status, body = http("GET", "/v1/ontology/tools")
    assert status == 200 and any(t["name"] == "ontology_search" for t in body["tools"])
    status, body = http("GET", "/v1/ontology/schema")
    assert status == 200 and "Vault" in body["result"]["object_types"]
    assert http("GET", "/v1/ontology/nope")[0] == 404
    assert http("POST", "/v1/ontology/tools/ontology_describe", b"{}", content_type="text/plain")[0] == 415
    assert http("POST", "/v1/ontology/tools/ontology_describe", b"{not json")[0] == 400
    assert http("POST", "/v1/ontology/tools/ontology_describe", b"x" * (65 * 1024))[0] == 413


def test_http_query_and_action_flow(http, reg):
    status, body = http("POST", "/v1/ontology/tools/ontology_search", {"object_type": "KeyVersion"})
    assert status == 200 and [r["key_id"] for r in body["result"]] == ["k1"]
    status, body = http("POST", "/v1/ontology/tools/ontology_get_object", {"object_type": "KeyVersion", "pk": "k2"})
    assert status == 403
    status, body = http("POST", "/v1/ontology/tools/ontology_action",
                        {"action": "rotate_key_metadata", "object_pk": "k1", "parameters": {"new_age": 3}})
    assert status == 200 and body["result"]["status"] == "simulated"
    status, body = http("POST", "/v1/ontology/tools/ontology_action",
                        {"action": "rotate_key_metadata", "object_pk": "k1", "parameters": {"new_age": 3},
                         "dry_run": False})
    assert status == 200 and body["result"]["status"] == "committed"
    # Committed through HTTP == persisted to disk.
    reloaded = OntologyRegistry(reg.persistence_path)
    assert reloaded.get_object("KeyVersion", "k1")["rotation_age_days"] == 3
    assert reloaded.verify_audit_log()
    status, body = http("POST", "/v1/ontology/tools/ontology_audit", {}, token=TOK_AUD)
    assert status == 200 and body["result"]["verified"] is True


def test_http_mcp_endpoint(http):
    status, body = http("POST", "/v1/ontology/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "ontology_aggregate", "arguments": {"metric": "rotation_age", "agg": "max"}}}, token=TOK_ROOT)
    assert status == 200 and body["result"]["structuredContent"]["result"]["groups"] == [{"key": "_all", "value": 90}]
    status, body = http("POST", "/v1/ontology/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert status == 202 and body is None


def test_mcp_rejects_invalid_request_ids(surface):
    for bad in ({"a": 1}, [1], True, 1.5):
        resp = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": bad, "method": "ping"})
        assert resp["error"]["code"] == -32600 and resp["id"] is None
    assert surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": "x", "method": "ping"})["result"] == {}


def test_http_unexpected_error_returns_500_not_dropped_connection(http, monkeypatch):
    def boom(self, *a, **k):
        raise RuntimeError("secret internal detail")
    monkeypatch.setattr(OntologyAgentSurface, "call_tool", boom)
    status, body = http("GET", "/v1/ontology/schema")
    assert status == 500 and body == {"error": "Internal error."}
    status, body = http("POST", "/v1/ontology/tools/ontology_describe", {})
    assert status == 500 and "secret" not in json.dumps(body)


@pytest.mark.parametrize("raw", [b'{"filters": {"x": NaN}}', b'{"limit": Infinity}', b"[" * 20000 + b"]" * 20000])
def test_http_rejects_nonfinite_and_pathologically_nested_json(http, raw):
    status, body = http("POST", "/v1/ontology/tools/ontology_search", raw)
    assert status == 400 and body == {"error": "Body is not valid JSON."}


@pytest.mark.parametrize("value", ["1_0", "+2", "-1", "abc", "1 2", "0x2", "2.0"])
def test_http_rejects_malformed_content_length(http, value):
    import http.client as hc
    from urllib.parse import urlparse
    # reuse the running server via the fixture's closure base URL
    base = http.__closure__ and next(c.cell_contents for c in http.__closure__ if isinstance(c.cell_contents, str) and c.cell_contents.startswith("http://"))
    u = urlparse(base)
    conn = hc.HTTPConnection(u.hostname, u.port, timeout=5)
    conn.putrequest("POST", "/v1/ontology/tools/ontology_describe")
    conn.putheader("Authorization", "Bearer " + TOK_ALICE)
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", value)
    conn.endheaders(b"{}")
    resp = conn.getresponse()
    assert resp.status == 400
    conn.close()


def test_stalled_body_times_out_with_408(reg, monkeypatch):
    import socket
    from cumulus_vault import ontology_agent
    monkeypatch.setattr(ontology_agent, "REQUEST_TIMEOUT_S", 0.3)
    server = create_server(reg, {TOK_ALICE: "alice"})
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5) as s:
            s.sendall(("POST /v1/ontology/tools/ontology_describe HTTP/1.1\r\nHost: x\r\n"
                       f"Authorization: Bearer {TOK_ALICE}\r\nContent-Type: application/json\r\n"
                       "Content-Length: 50\r\n\r\n{").encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
        assert data.startswith(b"HTTP/1.0 408") or data.startswith(b"HTTP/1.1 408")
    finally:
        server.shutdown()
        server.server_close()


def test_mcp_unexpected_tool_error_is_jsonrpc_internal_error(surface, monkeypatch):
    def boom(self, *a, **k):
        raise RuntimeError("secret internal detail")
    monkeypatch.setattr(OntologyAgentSurface, "call_tool", boom)
    resp = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                            "params": {"name": "ontology_describe", "arguments": {}}})
    assert resp["id"] == 7 and resp["error"]["code"] == -32603
    assert "secret" not in json.dumps(resp)


@pytest.mark.parametrize("ctype", ["Application/JSON", "APPLICATION/json; charset=utf-8"])
def test_http_content_type_is_case_insensitive(http, ctype):
    assert http("POST", "/v1/ontology/tools/ontology_describe", {}, content_type=ctype)[0] == 200


def test_nonfinite_results_never_emit_invalid_json(http, surface, monkeypatch):
    monkeypatch.setattr(OntologyAgentSurface, "call_tool", lambda self, *a, **k: {"v": float("nan")})
    status, body = http("POST", "/v1/ontology/tools/ontology_describe", {})
    assert status == 500 and body == {"error": "Internal error."}
    resp = surface.handle_jsonrpc("alice", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                            "params": {"name": "ontology_describe", "arguments": {}}})
    assert resp["error"]["code"] == -32603


def test_token_authenticator_rejects_non_string_principal():
    for bad in (5, None, "", b"alice"):
        with pytest.raises(ValueError):
            TokenAuthenticator({"x" * 16: bad})


@pytest.mark.parametrize("bad_name", [["ontology_describe"], {"a": 1}, 5, None])
def test_call_tool_non_string_name_is_404_not_typeerror(surface, bad_name):
    with pytest.raises(AgentToolError) as ei:
        surface.call_tool("alice", bad_name)
    assert ei.value.status == 404


@pytest.mark.parametrize("bad", [-1, 201, 10**9, 1.5, "5", True])
def test_search_limit_out_of_range_rejected(surface, bad):
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_search", {"object_type": "Vault", "limit": bad})
    assert e.value.status == 400


@pytest.mark.parametrize("bad", [-1, 1.5, "0", True, None])
def test_search_offset_invalid_rejected(surface, bad):
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_search", {"object_type": "Vault", "offset": bad})
    assert e.value.status == 400


@pytest.mark.parametrize("bad", [0, -1, 201, 1.5, "5", True])
def test_audit_limit_invalid_rejected(surface, bad):
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_audit", {"limit": bad})
    assert e.value.status == 400


def test_lineage_tool_rejects_bad_max_depth(surface):
    for bad in (0, -1, True, "2"):
        with pytest.raises(AgentToolError):
            surface.call_tool("alice", "ontology_lineage", {"node": "access_count", "max_depth": bad})


@pytest.mark.parametrize("key,bad", [("max_depth", 0), ("max_depth", -1), ("max_depth", True), ("max_depth", "2"),
                                      ("max_paths", 0), ("max_paths", 101), ("max_paths", 1.5), ("max_paths", True)])
def test_find_paths_rejects_bad_bounds(surface, key, bad):
    args = {"source_type": "KeyVersion", "source_pk": "k1", "target_type": "KeyVersion", "target_pk": "k1", key: bad}
    with pytest.raises(AgentToolError):
        surface.call_tool("alice", "ontology_find_paths", args)


@pytest.mark.parametrize("depth", [0, -1])
def test_neighbours_rejects_non_positive_depth(surface, depth):
    with pytest.raises(AgentToolError):
        surface.call_tool("alice", "ontology_neighbours", {"object_type": "KeyVersion", "pk": "k1", "depth": depth})


@pytest.mark.parametrize("args", [
    {"metric": "rotation_age", "agg": "median"},
    {"metric": "rotation_age", "agg": 5},
    {"metric": "rotation_age", "filters": "x"},
    {"metric": "rotation_age", "group_by": 7},
    {"metric": 3},
    {},
])
def test_aggregate_rejects_invalid_arguments(surface, args):
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_aggregate", args)
    assert e.value.status in (400, 404, 422)


def test_aggregate_unknown_metric_rejected(surface):
    with pytest.raises(AgentToolError):
        surface.call_tool("alice", "ontology_aggregate", {"metric": "no_such_metric"})


@pytest.mark.parametrize("bad", ["downstream", "", None, 1, "UPSTREAM"])
def test_lineage_tool_rejects_unknown_direction(surface, bad):
    with pytest.raises(AgentToolError) as e:
        surface.call_tool("alice", "ontology_lineage", {"node": "access_count", "direction": bad})
    assert e.value.status == 400
