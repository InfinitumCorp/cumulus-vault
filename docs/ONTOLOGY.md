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
