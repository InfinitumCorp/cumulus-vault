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
