# Unity Ontology Reference

Cumulus Vault incorporates a Databricks-style Unity Ontology layer for governing semantic objects, relationships, lineage, metrics, and actions.

## Model Overview
1. **Object Types**: Typed entities (Vault, SecretMetadata, KeyVersion, AccessPolicy, AuditEvent) with primary keys, typed properties, versioning, and lifecycle management.
2. **Link Types**: Directional relationships with cardinality constraints (`one-to-one`, `one-to-many`, `many-to-many`).
3. **Governed Metrics**: Canonical KPIs and derived attributes (e.g. `rotation_age`, `access_count`).
4. **Actions & Policies**: Declarative actions with parameter validation, pre-conditions, RBAC/ABAC policy checks, dry-run simulation, and hash-chained immutable audit logging.
5. **Lineage Graph**: Upstream-to-downstream provenance tracking and automated impact analysis.

## Registry rules (enforced on registration and on every write)
- Property types: `str`, `int`, `float`, `bool`, `dict`, `list`. A `bool` is never accepted where `int`/`float` is declared.
- The primary key must be a declared property. Instances with undeclared properties are rejected. This is how `SecretMetadata` stays limited to names and versions and can never hold a secret value.
- Re-registering an object type with a changed primary key, property set or deprecation flag bumps `schema_version`. The change (from/to version, added/removed properties, timestamp) is appended to `schema_history` and persisted. An identical re-registration is a no-op. `deprecate_object_type(name)` blocks new writes.
- Link cardinalities: `one-to-one`, `one-to-many` (a target has one source), `many-to-one` (a source has one target), `many-to-many`. Anything else is rejected. Duplicate links are rejected for every cardinality.
- Action parameters are strictly typed. Unknown parameters are rejected before any policy check or audit entry.
- Persistence: the JSON file is written to `<file>.tmp`, fsynced and atomically replaced, so a failed write leaves the previous file intact. Built-in metrics and actions are callables. They are not stored in the file and are re-bound on load.

## Lineage and provenance
- Nodes are classified and validated when an edge is recorded. A registered object type (`Vault`) is an `object`. `Type.property` (`KeyVersion.rotation_age_days`) is a `field`, and an undeclared property is rejected. A registered metric name is a `metric`. Anything else is external: a `source` when upstream, a `consumer` (for example `AI Agents`) when downstream. An explicit `upstream_kind`/`downstream_kind` must agree with the ontology.
- `add_lineage(up, transformation, down, recorded_by=...)` stores each edge with both kinds and an audit `timestamp`. `add_field_lineage(src_type, src_field, transformation, dst_type, dst_field)` records column-level lineage. Self-loops, blank names and edges that would close a cycle are rejected, so the graph stays a DAG. Re-adding an identical edge is a no-op.
- `impact_report(target, max_depth=None)` returns `{node, kind, depth, via, path}` for everything downstream. `impact_analysis(target)` returns just the node names. The analysis is conservative: an object's impact includes every downstream node of its fields, and a field's impact includes the consumers of its whole parent object (but not edges that start from sibling fields).
- `upstream_lineage(target)` returns provenance: every upstream node with its kind, hop depth and transformation.
- The seeded domain includes field-level lineage `KeyVersion.rotation_age_days -> rotation_age` and `AccessPolicy.permissions -> access_count`, and both metrics feed the `AI Agents` consumer.

## Query engine

All queries run against the persisted registry state, so results are the same after a reload.

- `search_objects(type, filters, sort_by=, descending=, limit=, offset=)`: a plain filter value means equality. A dict value applies operators: `eq ne gt gte lt lte in not_in contains prefix`, for example `{"rotation_age_days": {"gte": 30, "lt": 90}}`. Unknown properties, unknown operators and comparisons between mismatched types raise `SchemaError`, so an agent cannot probe for fields that do not exist, such as secret values. Missing values sort last.
- `traverse_links(type, pk, link_type=None, depth=1)`: returns the neighbour objects found within `depth` hops.
- `find_paths(src_type, src_pk, dst_type, dst_pk, max_depth=3, link_types=None, direction="both", max_paths=100)`: returns every simple multi-hop path, shortest first. Each hop is `{link_type, direction: out|in, from: {type, pk}, to: {type, pk}}`. `max_depth` is limited to 6 (`MAX_TRAVERSAL_DEPTH`) and `max_paths` caps the output.
- `aggregate_metric(metric, group_by=None, agg="sum", filters=None)`: applies the metric's single canonical computation to each matching object, then aggregates with `sum|avg|min|max|count`. `group_by` can be a property of the metric's object type, or `link:<LinkType>` to group by the linked owner's primary key. For example, `aggregate_metric("rotation_age", group_by="link:SecretMetadata-has-KeyVersion", agg="max")` gives the oldest key age per secret. Objects that are not linked go into the `None` bucket.

## Policies (RBAC + ABAC, row- and column-level)

Policy checks no longer trust principal names. A principal called `admin` gets nothing unless it is explicitly granted something.

- **Roles (RBAC, registry-wide):** `grant_role(principal, role, granted_by=...)` and `revoke_role(...)` record hash-chained audit entries. Role bindings persist in the ontology JSON file. The built-in roles are `ontology_admin` (every token), `key_operator` (read, rotate), `access_admin` (read, grant, revoke) and `auditor` (read).
- **AccessPolicy grants (ABAC, vault-scoped):** an `AccessPolicy` object (`principal`, `permissions` = comma- or space-separated tokens from `read`, `rotate`, `grant`, `revoke`, `admin`) applies only to the Vault it governs (`AccessPolicy-governs-Vault`). `resolve_vault()` walks KeyVersion -> SecretMetadata -> Vault, and AccessPolicy -> Vault. Objects that belong to no vault are reachable only through roles. `admin` implies all tokens.
- **Actions:** `ActionType.required_permission` is enforced by `authorize()` before any dry-run or commit. The required tokens are `rotate_key_metadata` -> `rotate`, `grant_access` -> `grant` and `revoke_access` -> `revoke`. `grant_access` also rejects unknown tokens (precondition) and privilege escalation: a grantor may only hand out tokens they hold on the same vault.
- **Row-level reads:** `read_object(principal, type, pk)` and `secure_search(principal, type, filters, ...)` return only rows in vaults where the principal holds `read`.
- **Column-level reads:** `column_policies` (persisted; default `AccessPolicy.permissions` needs `admin`) drops protected columns and lists them under `_masked`. A principal cannot filter or sort on a protected column unless a registry role grants that token. This stops masked values from being inferred through the query engine.
- **Metric fix:** `access_count` counts distinct valid permission tokens. It previously returned the string length.

## Agent surface (MCP tools + HTTP)

`cumulus_vault.ontology_agent` exposes the ontology to AI agents. It has no third-party dependencies.

- **Tools** (`OntologyAgentSurface.list_tools()`) are MCP-style descriptors `{name, description, inputSchema}`: `ontology_describe`, `ontology_get_object`, `ontology_search`, `ontology_neighbours`, `ontology_find_paths`, `ontology_metric`, `ontology_aggregate`, `ontology_lineage`, `ontology_action` and `ontology_audit`. Arguments are checked against the schema before any call: required fields, types, enums, min/max, and no unknown arguments.
- **Every call runs as a principal** through the policy-checked registry methods (`read_object`, `secure_search`, `secure_neighbours`, `secure_find_paths`, `secure_compute_metric`, `secure_aggregate_metric`, `execute_action`):
  - Traversal and paths never reveal or pass through rows the caller cannot read.
  - Metrics are column-guarded through field-level lineage. `access_count` derives from the admin-only `AccessPolicy.permissions` column (see `metric_protected_inputs()`), so it is denied to non-admins, and aggregation leaves out those rows.
  - Aggregates only include readable rows.
  - `ontology_action` defaults to `dry_run=true`. An agent must send `"dry_run": false` to commit, and every commit is written to the hash-chained audit log.
  - `ontology_audit` needs a registry role that includes `read` (for example `auditor`).
- **HTTP** (`create_server(registry, tokens, host="127.0.0.1", port=0)`) is a `ThreadingHTTPServer`. Every route needs `Authorization: Bearer <token>`. Tokens must be at least 16 characters, map to a principal, and are held only as SHA-256 digests, compared in constant time. Requests are not logged.
  - `GET /v1/ontology/tools`: list the tool descriptors.
  - `GET /v1/ontology/schema`: the result of `ontology_describe`.
  - `POST /v1/ontology/tools/<tool>`: the JSON body is the tool's arguments. Returns `{"result": ...}`, or `{"error"}` with status 400, 401, 403, 404, 413 or 415.
  - `POST /v1/ontology/mcp`: MCP JSON-RPC 2.0 with `initialize`, `ping`, `tools/list` and `tools/call`. A policy denial comes back as `isError: true`. Notifications get a 202 response.
- Bodies must be `application/json` and at most 64 KiB. Search `limit` is capped at 200 and traversal depth at 6.
- **Extending:** add a descriptor to `TOOLS` and a `_t_<suffix>` method on `OntologyAgentSurface`, and keep all data access inside a `secure_*` registry method.

## Command line: `cvault ontology`

The CLI wires the registry and the agent surface together. Both subcommands use `--db <file>` (default `<home>/ontology.json`); the ontology store is separate from the backup ledger.

- `cvault ontology describe [--db FILE]` prints the schema as JSON: object types (with primary key, properties, schema version, deprecation, protected columns), link types, metrics and actions. It never prints data rows, so it needs no token or role.
- `cvault ontology sync [--db FILE]` upserts real vault state into the ontology and prints counts as JSON. Vault comes from the home directory, SecretMetadata from backup labels (`version_count`, `status` live/pruned), KeyVersion from the current and retired key files (only `stat`-ed for age and size, never read) and AuditEvent from ledger entries (`ledger-<seq>`). It is idempotent, never deletes objects, never stores secret values and leaves AccessPolicy (role bindings) alone. KeyVersions are not linked to SecretMetadata because a backup does not record which key sealed it. Each run also records four idempotent source lineage edges (`vault:home` -> Vault, `vault:ledger` -> SecretMetadata and AuditEvent, `vault:key-files` -> KeyVersion, recorded by `ontology_sync`), so impact analysis on a source lists the objects it feeds.
- `cvault ontology serve --tokens FILE [--db FILE] [--host 127.0.0.1] [--port 8765] [--allow-remote]` loads the ontology from `--db` (seeding the default domain if the file does not exist yet) and serves the HTTP/MCP agent surface described above. It prints one JSON line when listening, e.g. `{"listening": "http://127.0.0.1:8765", "host": "127.0.0.1", "port": 8765, "persistence": ".../ontology.json", "principals": 2}`, then serves until interrupted (SIGINT/SIGTERM shut the socket down cleanly). `--port 0` picks a free port.
  - **Token file** is a JSON object mapping principal to bearer token: `{"alice": "<token of 16+ chars>", "root": "<another token>"}`. Tokens must be unique; a duplicate, a short token or a blank principal is rejected. The file must not be accessible by group or others (`chmod 600 tokens.json`), otherwise startup fails with a hint. Its contents are never printed, logged or stored — the server keeps only SHA-256 digests.
  - **Bind guard:** only loopback hosts (`127.0.0.1`, `::1`, `localhost`) are accepted unless `--allow-remote` is given explicitly. Ports must be 0-65535.
  - State changes made through the surface (committed actions, their audit entries) are persisted to `--db` immediately; dry-runs and reads do not write.

Example:

```sh
printf '%s' '{"root": "'"$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"'"}' > tokens.json
chmod 600 tokens.json
cvault ontology serve --db ~/.cumulus-vault/ontology.json --tokens tokens.json --port 8765
```

Then `curl -H "Authorization: Bearer <token>" http://127.0.0.1:8765/v1/ontology/schema`.

`cvault ontology serve --sync-interval N` re-runs the vault sync every N seconds (N >= 1; 0 disables, the default) on a background thread. The sync holds the agent surface lock, so it never interleaves with an agent read or action, and a failed sync logs only the exception class to stderr and keeps serving.

## How to extend the ontology

- **New object type:** register it in `src/cumulus_vault/ontology.py` with a primary key, typed properties, a schema version and tags. Mark value-bearing columns as protected so column policies mask them. Never add a property that holds a secret value.
- **New link type:** give it a source type, a target type and a cardinality (one-to-one, one-to-many or many-to-many). Writes that break the constraints are rejected.
- **New metric:** define one canonical computation, then reference it by name. Do not recompute it elsewhere.
- **New action:** declare typed parameters, pre-conditions and the object type it binds to. Every action supports dry-run, and committed actions append a hash-chained audit entry. Add a policy rule before exposing it to agents.
- **New data source:** extend `ontology_sync.py` with an idempotent upsert that never deletes and never reads secret values. Record lineage edges for each field it fills.
- **Tests:** add unit tests next to `tests/test_ontology_*.py` and an integration test through the agent surface. Never weaken an existing assertion.
