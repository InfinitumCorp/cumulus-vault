# Unity Ontology Reference

Cumulus Vault incorporates a Databricks-style Unity Ontology layer for governing semantic objects, relationships, lineage, metrics, and actions.

## Model Overview
1. **Object Types**: Typed entities (Vault, SecretMetadata, KeyVersion, AccessPolicy, AuditEvent) with primary keys, typed properties, versioning, and lifecycle management.
2. **Link Types**: Directional relationships with cardinality constraints (`one-to-one`, `one-to-many`, `many-to-many`).
3. **Governed Metrics**: Canonical KPIs and derived attributes (e.g. `rotation_age`, `access_count`).
4. **Actions & Policies**: Declarative actions with parameter validation, pre-conditions, RBAC/ABAC policy checks, dry-run simulation, and hash-chained immutable audit logging.
5. **Lineage Graph**: Upstream-to-downstream provenance tracking and automated impact analysis.
