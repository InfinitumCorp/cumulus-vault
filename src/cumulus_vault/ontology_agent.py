"""Agent surface for the Unity Ontology: MCP-style tool descriptors, a policy-
enforcing dispatcher, and a small stdlib HTTP server (REST + MCP JSON-RPC).

Every tool call runs as an authenticated principal and goes through the
registry's secure_* reads and execute_action, so agents get exactly the rows,
columns, metrics and actions their RBAC/ABAC grants allow. Actions default to
dry_run=True; an agent must ask for a commit explicitly.

No third-party dependencies: the server is http.server.ThreadingHTTPServer,
bound to 127.0.0.1 by default. Bearer tokens are held only as SHA-256 digests.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .ontology import (
    AGGREGATIONS,
    MAX_TRAVERSAL_DEPTH,
    OntologyError,
    OntologyRegistry,
    PolicyError,
)

MCP_PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "cumulus-vault-ontology"
MAX_BODY_BYTES = 64 * 1024
MAX_SEARCH_LIMIT = 200
REQUEST_TIMEOUT_S = 30.0  # per-socket-operation; stops stalled clients pinning a thread forever


class AgentToolError(Exception):
    """Tool call error carrying an HTTP status code."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _schema(props: dict[str, dict[str, Any]], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


_S = {"type": "string"}
_I = {"type": "integer"}
_B = {"type": "boolean"}
_O = {"type": "object"}

TOOLS: list[dict[str, Any]] = [
    {"name": "ontology_describe",
     "description": "Describe the governed ontology: object types, link types, metrics, actions and protected columns. Never returns data rows.",
     "inputSchema": _schema({})},
    {"name": "ontology_get_object",
     "description": "Read one object by primary key. Needs 'read' on its vault; protected columns are dropped and listed under _masked.",
     "inputSchema": _schema({"object_type": _S, "pk": _S}, ["object_type", "pk"])},
    {"name": "ontology_search",
     "description": "Filtered search over one object type (operators eq/ne/gt/gte/lt/lte/in/not_in/contains/prefix). Only readable rows are returned.",
     "inputSchema": _schema({"object_type": _S, "filters": _O, "sort_by": _S, "descending": _B,
                             "limit": {"type": "integer", "minimum": 0, "maximum": MAX_SEARCH_LIMIT},
                             "offset": {"type": "integer", "minimum": 0}}, ["object_type"])},
    {"name": "ontology_neighbours",
     "description": f"Objects linked to an object, up to depth {MAX_TRAVERSAL_DEPTH}. Never walks through rows the caller cannot read.",
     "inputSchema": _schema({"object_type": _S, "pk": _S, "link_type": _S,
                             "depth": {"type": "integer", "minimum": 1, "maximum": MAX_TRAVERSAL_DEPTH},
                             "direction": {"type": "string", "enum": ["out", "in", "both"]}}, ["object_type", "pk"])},
    {"name": "ontology_find_paths",
     "description": "All simple link paths between two objects, shortest first, restricted to readable nodes.",
     "inputSchema": _schema({"source_type": _S, "source_pk": _S, "target_type": _S, "target_pk": _S,
                             "max_depth": {"type": "integer", "minimum": 1, "maximum": MAX_TRAVERSAL_DEPTH},
                             "link_types": {"type": "array", "items": _S},
                             "direction": {"type": "string", "enum": ["out", "in", "both"]},
                             "max_paths": {"type": "integer", "minimum": 1, "maximum": 100}},
                            ["source_type", "source_pk", "target_type", "target_pk"])},
    {"name": "ontology_metric",
     "description": "Compute a governed metric for one object with its single canonical definition.",
     "inputSchema": _schema({"metric": _S, "pk": _S}, ["metric", "pk"])},
    {"name": "ontology_aggregate",
     "description": "Group-by aggregation of a governed metric over the rows the caller may read. group_by is a property or 'link:<LinkType>'.",
     "inputSchema": _schema({"metric": _S, "group_by": _S,
                             "agg": {"type": "string", "enum": sorted(AGGREGATIONS)}, "filters": _O}, ["metric"])},
    {"name": "ontology_lineage",
     "description": "Lineage for a node: 'impact' lists everything downstream, 'upstream' lists provenance.",
     "inputSchema": _schema({"node": _S, "direction": {"type": "string", "enum": ["impact", "upstream"]},
                             "max_depth": {"type": "integer", "minimum": 1}}, ["node"])},
    {"name": "ontology_action",
     "description": "Run a governed action (rotate_key_metadata, grant_access, revoke_access, ...). dry_run defaults to true and returns the planned change without committing.",
     "inputSchema": _schema({"action": _S, "object_pk": _S, "parameters": _O, "dry_run": _B},
                            ["action", "object_pk"])},
    {"name": "ontology_audit",
     "description": "Verify the hash-chained audit log and return its most recent entries. Needs a registry role with 'read'.",
     "inputSchema": _schema({"limit": {"type": "integer", "minimum": 1, "maximum": MAX_SEARCH_LIMIT}})},
]
_TOOLS_BY_NAME = {t["name"]: t for t in TOOLS}

_JSON_TYPES: dict[str, Callable[[Any], bool]] = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
}


def validate_arguments(schema: dict[str, Any], args: Any) -> dict[str, Any]:
    """Validate tool arguments against the descriptor's (restricted) JSON Schema."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise AgentToolError("Tool arguments must be a JSON object.")
    props = schema.get("properties", {})
    extra = sorted(set(args) - set(props))
    if extra:
        raise AgentToolError(f"Unknown argument(s): {', '.join(extra)}.")
    for req in schema.get("required", []):
        if req not in args:
            raise AgentToolError(f"Missing required argument '{req}'.")
    for name, val in args.items():
        spec = props[name]
        if not _JSON_TYPES[spec["type"]](val):
            raise AgentToolError(f"Argument '{name}' must be of type {spec['type']}.")
        if "enum" in spec and val not in spec["enum"]:
            raise AgentToolError(f"Argument '{name}' must be one of {spec['enum']}.")
        if "minimum" in spec and val < spec["minimum"]:
            raise AgentToolError(f"Argument '{name}' must be >= {spec['minimum']}.")
        if "maximum" in spec and val > spec["maximum"]:
            raise AgentToolError(f"Argument '{name}' must be <= {spec['maximum']}.")
        if spec["type"] == "array" and "items" in spec:
            if not all(_JSON_TYPES[spec["items"]["type"]](x) for x in val):
                raise AgentToolError(f"Argument '{name}' items must be of type {spec['items']['type']}.")
    return args


class OntologyAgentSurface:
    """Policy-enforcing tool dispatcher shared by the HTTP routes and MCP."""

    def __init__(self, registry: OntologyRegistry):
        self.registry = registry
        self._lock = threading.RLock()

    @staticmethod
    def list_tools() -> list[dict[str, Any]]:
        return json.loads(json.dumps(TOOLS))  # deep copy; callers cannot mutate ours

    def call_tool(self, principal: str, name: str, arguments: Any = None) -> Any:
        if not principal or not isinstance(principal, str):
            raise AgentToolError("Unauthenticated.", 401)
        tool = _TOOLS_BY_NAME.get(name) if isinstance(name, str) else None  # unhashable names must not raise TypeError
        if tool is None:
            raise AgentToolError(f"Unknown tool '{name}'.", 404)
        args = validate_arguments(tool["inputSchema"], arguments)
        handler = getattr(self, "_t_" + name[len("ontology_"):])
        with self._lock:
            try:
                return handler(principal, **args)
            except PolicyError as e:
                raise AgentToolError(str(e), 403) from e
            except OntologyError as e:
                raise AgentToolError(str(e), 400) from e

    # ---------------------------------------------------------------- tools

    def _t_describe(self, principal: str) -> dict[str, Any]:
        r = self.registry
        return {
            "object_types": {n: {"primary_key": t.primary_key, "properties": dict(t.properties),
                                 "schema_version": t.schema_version, "deprecated": t.deprecated,
                                 "protected_columns": dict(r.column_policies.get(n, {}))}
                             for n, t in r.object_types.items()},
            "link_types": {n: {"source_type": lt.source_type, "target_type": lt.target_type,
                               "cardinality": lt.cardinality} for n, lt in r.link_types.items()},
            "metrics": {n: {"object_type": m.object_type, "description": m.description,
                            "protected_inputs": r.metric_protected_inputs(n)}
                        for n, m in r.metric_definitions.items()},
            "actions": {n: {"object_type": a.object_type, "parameters": dict(a.parameters),
                            "required_permission": a.required_permission} for n, a in r.action_types.items()},
        }

    def _t_get_object(self, principal: str, object_type: str, pk: str) -> dict[str, Any]:
        if object_type not in self.registry.object_types:
            raise AgentToolError(f"Object type '{object_type}' not registered.", 404)
        obj = self.registry.read_object(principal, object_type, pk)
        if obj is None:
            raise AgentToolError(f"{object_type} '{pk}' not found.", 404)
        return obj

    def _t_search(self, principal: str, object_type: str, filters: dict | None = None, sort_by: str | None = None,
                  descending: bool = False, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return self.registry.secure_search(principal, object_type, filters, sort_by=sort_by,
                                           descending=descending, limit=limit, offset=offset)

    def _t_neighbours(self, principal: str, object_type: str, pk: str, link_type: str | None = None,
                      depth: int = 1, direction: str = "both") -> list[dict[str, Any]]:
        return self.registry.secure_neighbours(principal, object_type, pk, link_type=link_type,
                                               depth=depth, direction=direction)

    def _t_find_paths(self, principal: str, source_type: str, source_pk: str, target_type: str, target_pk: str,
                      **kw: Any) -> list[list[dict[str, Any]]]:
        return self.registry.secure_find_paths(principal, source_type, source_pk, target_type, target_pk, **kw)

    def _t_metric(self, principal: str, metric: str, pk: str) -> dict[str, Any]:
        return {"metric": metric, "pk": pk, "value": self.registry.secure_compute_metric(principal, metric, pk)}

    def _t_aggregate(self, principal: str, metric: str, group_by: str | None = None, agg: str = "sum",
                     filters: dict | None = None) -> dict[str, Any]:
        res = self.registry.secure_aggregate_metric(principal, metric, group_by=group_by, agg=agg, filters=filters)
        # JSON object keys must be strings; keep the None bucket explicit.
        return {"metric": metric, "agg": agg, "group_by": group_by,
                "groups": [{"key": k, "value": v} for k, v in res.items()]}

    def _t_lineage(self, principal: str, node: str, direction: str = "impact",
                   max_depth: int | None = None) -> list[dict[str, Any]]:
        if direction == "upstream":
            rows = self.registry.upstream_lineage(node)
            return [r for r in rows if max_depth is None or r["depth"] <= max_depth]
        return self.registry.impact_report(node, max_depth=max_depth)

    def _t_action(self, principal: str, action: str, object_pk: str, parameters: dict | None = None,
                  dry_run: bool = True) -> dict[str, Any]:
        return self.registry.execute_action(action, principal, object_pk, parameters or {}, dry_run=dry_run)

    def _t_audit(self, principal: str, limit: int = 20) -> dict[str, Any]:
        if "read" not in self.registry.effective_permissions(principal, None):
            raise PolicyError(f"Policy access denied: principal '{principal}' needs a registry role with 'read' for the audit log.")
        log = self.registry.audit_log
        return {"verified": self.registry.verify_audit_log(), "entries": len(log),
                "recent": [dict(e) for e in log[-limit:]]}

    # ---------------------------------------------------------------- MCP

    def handle_jsonrpc(self, principal: str, msg: Any) -> dict[str, Any] | None:
        """Handle one MCP JSON-RPC 2.0 message (initialize, tools/list, tools/call, ping).
        Returns None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        if "id" not in msg:
            return None
        if msg["id"] is not None and (isinstance(msg["id"], bool) or not isinstance(msg["id"], (str, int))):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        mid, method, params = msg["id"], msg["method"], msg.get("params") or {}

        def ok(result: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": mid, "result": result}

        if method == "initialize":
            return ok({"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}},
                       "serverInfo": {"name": SERVER_NAME, "version": "1"}})
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": self.list_tools()})
        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Invalid params"}}
            if params["name"] not in _TOOLS_BY_NAME:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"Unknown tool '{params['name']}'"}}
            try:
                result = self.call_tool(principal, params["name"], params.get("arguments"))
                text = json.dumps(result, sort_keys=True, allow_nan=False)
            except AgentToolError as e:
                return ok({"content": [{"type": "text", "text": str(e)}], "isError": True})
            except Exception:  # noqa: BLE001 - JSON-RPC callers get a correlated error, no internals
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": "Internal error"}}
            return ok({"content": [{"type": "text", "text": text}],
                       "structuredContent": {"result": result}, "isError": False})
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


class TokenAuthenticator:
    """Maps bearer tokens to principals. Only SHA-256 digests are kept."""

    def __init__(self, tokens: dict[str, str]):
        self._entries: list[tuple[bytes, str]] = []
        for token, principal in tokens.items():
            if not isinstance(token, str) or len(token) < 16:
                raise ValueError("Bearer tokens must be strings of at least 16 characters.")
            if not isinstance(principal, str) or not principal:
                raise ValueError("Each token must map to a non-empty principal.")
            self._entries.append((_token_digest(token), principal))

    def principal_for(self, header: str | None) -> str | None:
        # RFC 7235: the auth scheme name is case-insensitive.
        if not header or header[:7].lower() != "bearer ":
            return None
        digest = _token_digest(header[7:].strip())
        found = None
        for d, principal in self._entries:  # constant-time compare against every entry
            if hmac.compare_digest(d, digest):
                found = principal
        return found


def make_handler(surface: OntologyAgentSurface, auth: TokenAuthenticator) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "CumulusVaultOntology/1"
        sys_version = ""
        timeout = REQUEST_TIMEOUT_S

        def log_message(self, fmt: str, *args: Any) -> None:  # no request logging (headers carry tokens)
            pass

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")  # never emit NaN/Infinity (invalid JSON)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _principal(self) -> str | None:
            p = auth.principal_for(self.headers.get("Authorization"))
            if p is None:
                self._send(401, {"error": "Unauthenticated."})
            return p

        def _body(self) -> Any:
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            if not (raw_len.isascii() and raw_len.isdigit()):  # reject "+5", "1_0", "-1", unicode digits
                raise AgentToolError("Bad Content-Length.")
            length = int(raw_len)
            if length > MAX_BODY_BYTES:
                raise AgentToolError("Request body too large.", 413)
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                raise AgentToolError("Content-Type must be application/json.", 415)
            try:
                raw = self.rfile.read(length) if length else b"{}"
            except TimeoutError:
                self.close_connection = True
                raise AgentToolError("Timed out reading request body.", 408)
            if len(raw) != length and length:
                self.close_connection = True
                raise AgentToolError("Truncated request body.")
            def _reject_constant(name: str) -> Any:
                raise ValueError(f"Non-finite JSON constant {name}.")

            try:
                return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
            except (UnicodeDecodeError, ValueError, RecursionError):  # JSONDecodeError is a ValueError
                raise AgentToolError("Body is not valid JSON.")

        def do_GET(self) -> None:  # noqa: N802
            principal = self._principal()
            if principal is None:
                return
            path = self.path.split("?", 1)[0]
            try:
                if path == "/v1/ontology/tools":
                    self._send(200, {"tools": surface.list_tools()})
                elif path == "/v1/ontology/schema":
                    self._send(200, {"result": surface.call_tool(principal, "ontology_describe", {})})
                else:
                    self._send(404, {"error": "Not found."})
            except AgentToolError as e:
                self._send(e.status, {"error": str(e)})
            except Exception:  # noqa: BLE001 - never drop the connection or leak internals
                self._send(500, {"error": "Internal error."})

        def do_POST(self) -> None:  # noqa: N802
            principal = self._principal()
            if principal is None:
                return
            path = self.path.split("?", 1)[0]
            try:
                body = self._body()
                if path == "/v1/ontology/mcp":
                    resp = surface.handle_jsonrpc(principal, body)
                    if resp is None:
                        self.send_response(202)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self._send(200, resp)
                    return
                prefix = "/v1/ontology/tools/"
                if path.startswith(prefix) and "/" not in path[len(prefix):]:
                    result = surface.call_tool(principal, path[len(prefix):], body)
                    self._send(200, {"result": result})
                    return
                self._send(404, {"error": "Not found."})
            except AgentToolError as e:
                self._send(e.status, {"error": str(e)})
            except Exception:  # noqa: BLE001 - never drop the connection or leak internals
                self._send(500, {"error": "Internal error."})

    return Handler


def create_server(registry: OntologyRegistry, tokens: dict[str, str], host: str = "127.0.0.1",
                  port: int = 0) -> ThreadingHTTPServer:
    """Build (not start) the agent HTTP server. port=0 picks a free port."""
    surface = OntologyAgentSurface(registry)
    server = ThreadingHTTPServer((host, port), make_handler(surface, TokenAuthenticator(tokens)))
    server.daemon_threads = True
    return server
