"""Databricks-style Unity Ontology implementation for Cumulus Vault."""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


class OntologyError(Exception):
    """Base exception for all ontology errors."""
    pass


class SchemaError(OntologyError):
    """Raised when an object or link violates registry schema validation."""
    pass


class PolicyError(OntologyError):
    """Raised when an action violates RBAC/ABAC or pre-condition policies."""
    pass


class LineageError(OntologyError):
    """Raised on invalid lineage operations or missing provenance nodes."""
    pass


PROPERTY_TYPES = frozenset({"str", "int", "float", "bool", "dict", "list"})
CARDINALITIES = frozenset({"one-to-one", "one-to-many", "many-to-one", "many-to-many"})
LINEAGE_NODE_KINDS = frozenset({"source", "transformation", "object", "field", "metric", "consumer"})


def _check_value_type(name: str, expected_type: str, val: Any, exc: type[OntologyError]) -> None:
    """Strict type check; bool is not accepted where int/float is declared."""
    ok = {
        "int": isinstance(val, int) and not isinstance(val, bool),
        "float": isinstance(val, (int, float)) and not isinstance(val, bool),
        "str": isinstance(val, str),
        "bool": isinstance(val, bool),
        "dict": isinstance(val, dict),
        "list": isinstance(val, list),
    }.get(expected_type)
    if ok is None:
        raise exc(f"'{name}' declares unknown type '{expected_type}'.")
    if not ok:
        raise exc(f"'{name}' must be {expected_type}, got {type(val).__name__}")


@dataclass
class ObjectType:
    name: str
    primary_key: str
    properties: dict[str, str]  # property_name -> data_type (e.g. "str", "int", "float", "bool", "dict")
    schema_version: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)
    deprecated: bool = False

    def validate_instance(self, data: dict[str, Any]) -> None:
        if self.deprecated:
            raise SchemaError(f"Object type '{self.name}' is deprecated and cannot accept new instances.")
        if self.primary_key not in data:
            raise SchemaError(f"Instance of '{self.name}' missing primary key '{self.primary_key}'.")
        unknown = sorted(set(data) - set(self.properties))
        if unknown:
            raise SchemaError(f"Instance of '{self.name}' has undeclared properties: {', '.join(unknown)}")
        for prop, expected_type in self.properties.items():
            if prop in data:
                _check_value_type(f"Property '{prop}'", expected_type, data[prop], SchemaError)

    def validate_definition(self) -> None:
        if not self.name:
            raise SchemaError("Object type needs a name.")
        if self.primary_key not in self.properties:
            raise SchemaError(f"Primary key '{self.primary_key}' of '{self.name}' is not a declared property.")
        for prop, t in self.properties.items():
            if t not in PROPERTY_TYPES:
                raise SchemaError(f"Property '{prop}' of '{self.name}' has unknown type '{t}'.")


@dataclass
class LinkType:
    name: str
    source_type: str
    target_type: str
    cardinality: str  # "one-to-one", "one-to-many", "many-to-many"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class MetricDefinition:
    name: str
    object_type: str
    description: str
    expression_fn: Callable[[dict[str, Any]], Any]
    canonical: bool = True


@dataclass
class ActionType:
    name: str
    object_type: str
    parameters: dict[str, str]  # param_name -> data_type
    preconditions: list[Callable[[dict[str, Any], dict[str, Any]], bool]] = field(default_factory=list)
    policy_checks: list[Callable[[dict[str, Any], dict[str, Any], str], bool]] = field(default_factory=list)
    executor: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None


class OntologyRegistry:
    """Unity Catalog style Ontology Registry with schema validation, links, metrics, lineage, actions and persistence."""

    def __init__(self, persistence_path: Path | None = None):
        self.persistence_path = Path(persistence_path) if persistence_path else None
        self.object_types: dict[str, ObjectType] = {}
        self.link_types: dict[str, LinkType] = {}
        self.metric_definitions: dict[str, MetricDefinition] = {}
        self.action_types: dict[str, ActionType] = {}

        self.objects: dict[str, dict[str, dict[str, Any]]] = {}  # object_type -> {pk_value: object_data}
        self.links: list[dict[str, Any]] = []  # list of {link_type, source_type, source_pk, target_type, target_pk}
        self.lineage_edges: list[dict[str, Any]] = []  # list of {upstream, transformation, downstream}
        self.audit_log: list[dict[str, Any]] = []  # append-only hash-chained audit log
        self.schema_history: list[dict[str, Any]] = []  # recorded object-type version changes

        if self.persistence_path and self.persistence_path.exists():
            self.load()
        else:
            self._seed_default_domain()

    def register_object_type(self, obj_type: ObjectType) -> None:
        """Register or re-register an object type.

        Re-registering with a different primary key, properties or deprecation
        state bumps schema_version and records the change in schema_history.
        """
        obj_type.validate_definition()
        old = self.object_types.get(obj_type.name)
        if old is not None:
            changed = (old.primary_key, old.properties, old.deprecated) != (
                obj_type.primary_key, obj_type.properties, obj_type.deprecated)
            if not changed:
                obj_type.schema_version = old.schema_version
                self.object_types[obj_type.name] = obj_type
                self.save()
                return
            obj_type.schema_version = max(obj_type.schema_version, old.schema_version + 1)
            self.schema_history.append({
                "object_type": obj_type.name,
                "from_version": old.schema_version,
                "to_version": obj_type.schema_version,
                "added": sorted(set(obj_type.properties) - set(old.properties)),
                "removed": sorted(set(old.properties) - set(obj_type.properties)),
                "deprecated": obj_type.deprecated,
                "timestamp": time.time(),
            })
        self.object_types[obj_type.name] = obj_type
        if obj_type.name not in self.objects:
            self.objects[obj_type.name] = {}
        self.save()

    def deprecate_object_type(self, name: str) -> ObjectType:
        if name not in self.object_types:
            raise SchemaError(f"Object type '{name}' not registered.")
        old = self.object_types[name]
        self.register_object_type(ObjectType(old.name, old.primary_key, dict(old.properties),
                                             old.schema_version, dict(old.metadata), True))
        return self.object_types[name]

    def register_link_type(self, link_type: LinkType) -> None:
        if link_type.cardinality not in CARDINALITIES:
            raise SchemaError(f"Unknown cardinality '{link_type.cardinality}' for link type '{link_type.name}'.")
        if link_type.source_type not in self.object_types:
            raise SchemaError(f"Source object type '{link_type.source_type}' not registered.")
        if link_type.target_type not in self.object_types:
            raise SchemaError(f"Target object type '{link_type.target_type}' not registered.")
        self.link_types[link_type.name] = link_type
        self.save()

    def register_metric(self, metric: MetricDefinition) -> None:
        if metric.object_type not in self.object_types:
            raise SchemaError(f"Object type '{metric.object_type}' not registered.")
        self.metric_definitions[metric.name] = metric
        self.save()

    def register_action(self, action: ActionType) -> None:
        if action.object_type not in self.object_types:
            raise SchemaError(f"Object type '{action.object_type}' not registered.")
        self.action_types[action.name] = action
        self.save()

    def put_object(self, object_type: str, data: dict[str, Any]) -> dict[str, Any]:
        if object_type not in self.object_types:
            raise SchemaError(f"Object type '{object_type}' not registered.")
        ot = self.object_types[object_type]
        ot.validate_instance(data)
        pk_val = str(data[ot.primary_key])
        self.objects[object_type][pk_val] = data
        self.save()
        return data

    def get_object(self, object_type: str, pk_value: str) -> dict[str, Any] | None:
        return self.objects.get(object_type, {}).get(str(pk_value))

    def link_objects(self, link_type_name: str, source_pk: str, target_pk: str) -> dict[str, Any]:
        if link_type_name not in self.link_types:
            raise SchemaError(f"Link type '{link_type_name}' not registered.")
        lt = self.link_types[link_type_name]
        src_map = self.objects.get(lt.source_type, {})
        tgt_map = self.objects.get(lt.target_type, {})
        if str(source_pk) not in src_map:
            raise SchemaError(f"Source object '{source_pk}' of type '{lt.source_type}' not found.")
        if str(target_pk) not in tgt_map:
            raise SchemaError(f"Target object '{target_pk}' of type '{lt.target_type}' not found.")

        # Check cardinality constraints
        for lk in self.links:
            if (lk["link_type"] == link_type_name and lk["source_pk"] == str(source_pk)
                    and lk["target_pk"] == str(target_pk)):
                raise SchemaError(f"Link '{link_type_name}' {source_pk}->{target_pk} already exists.")
        if lt.cardinality == "one-to-one":
            for lk in self.links:
                if lk["link_type"] == link_type_name:
                    if lk["source_pk"] == str(source_pk):
                        raise SchemaError(f"One-to-one cardinality violation: source '{source_pk}' already linked.")
                    if lk["target_pk"] == str(target_pk):
                        raise SchemaError(f"One-to-one cardinality violation: target '{target_pk}' already linked.")
        elif lt.cardinality == "one-to-many":
            for lk in self.links:
                if lk["link_type"] == link_type_name and lk["target_pk"] == str(target_pk):
                    raise SchemaError(f"One-to-many cardinality violation: target '{target_pk}' already has a source.")
        elif lt.cardinality == "many-to-one":
            for lk in self.links:
                if lk["link_type"] == link_type_name and lk["source_pk"] == str(source_pk):
                    raise SchemaError(f"Many-to-one cardinality violation: source '{source_pk}' already has a target.")

        link_record = {
            "link_type": link_type_name,
            "source_type": lt.source_type,
            "source_pk": str(source_pk),
            "target_type": lt.target_type,
            "target_pk": str(target_pk)
        }
        self.links.append(link_record)
        self.save()
        return link_record

    # ------------------------------------------------------------------ lineage

    def _lineage_node_kind(self, ref: str, explicit: str | None, default: str) -> str:
        """Classify a lineage node and validate ontology references.

        * a registered object type name             -> "object"
        * "<ObjectType>.<property>" of a registered type -> "field"
          (an undeclared property is rejected, which catches typos)
        * a registered metric name                   -> "metric"
        * anything else is external: ``default`` ("source" upstream,
          "consumer" downstream) unless ``explicit`` says otherwise.
        """
        if not isinstance(ref, str) or not ref.strip():
            raise LineageError("Lineage node names must be non-empty strings.")
        if explicit is not None and explicit not in LINEAGE_NODE_KINDS:
            raise LineageError(f"Unknown lineage node kind '{explicit}'.")
        if ref in self.object_types:
            inferred = "object"
        elif "." in ref and ref.split(".", 1)[0] in self.object_types:
            type_name, prop = ref.split(".", 1)
            if prop not in self.object_types[type_name].properties:
                raise LineageError(f"'{prop}' is not a declared property of '{type_name}'.")
            inferred = "field"
        elif ref in self.metric_definitions:
            inferred = "metric"
        else:
            return explicit or default
        if explicit is not None and explicit != inferred:
            raise LineageError(f"'{ref}' is an ontology {inferred}, not a {explicit}.")
        return inferred

    def _raw_downstream(self, start: str) -> set[str]:
        seen: set[str] = set()
        queue = [start]
        while queue:
            cur = queue.pop(0)
            for edge in self.lineage_edges:
                if edge["upstream"] == cur and edge["downstream"] not in seen:
                    seen.add(edge["downstream"])
                    queue.append(edge["downstream"])
        return seen

    def add_lineage(self, upstream: str, transformation: str, downstream: str, *,
                    upstream_kind: str | None = None, downstream_kind: str | None = None,
                    recorded_by: str | None = None) -> dict[str, Any]:
        """Record a provenance edge upstream -[transformation]-> downstream.

        Nodes may be objects ("Vault"), fields ("KeyVersion.rotation_age_days"),
        metrics ("rotation_age"), external sources or downstream consumers
        such as agents. The edge carries an audit timestamp. Re-adding an
        identical edge is idempotent; an edge that would close a cycle is
        rejected so the lineage graph stays a DAG.
        """
        if not isinstance(transformation, str) or not transformation.strip():
            raise LineageError("Lineage transformation must be a non-empty string.")
        up_kind = self._lineage_node_kind(upstream, upstream_kind, "source")
        down_kind = self._lineage_node_kind(downstream, downstream_kind, "consumer")
        if upstream == downstream:
            raise LineageError(f"Lineage self-loop on '{upstream}'.")
        for edge in self.lineage_edges:
            if (edge["upstream"], edge["transformation"], edge["downstream"]) == (upstream, transformation, downstream):
                return edge
        if upstream in self._raw_downstream(downstream):
            raise LineageError(f"Lineage edge {upstream} -> {downstream} would create a cycle.")
        edge: dict[str, Any] = {
            "upstream": upstream,
            "transformation": transformation,
            "downstream": downstream,
            "upstream_kind": up_kind,
            "downstream_kind": down_kind,
            "timestamp": time.time(),
        }
        if recorded_by:
            edge["recorded_by"] = recorded_by
        self.lineage_edges.append(edge)
        self.save()
        return edge

    def add_field_lineage(self, source_type: str, source_field: str, transformation: str,
                          target_type: str, target_field: str, *, recorded_by: str | None = None) -> dict[str, Any]:
        """Column-level lineage between two declared ontology properties."""
        up, down = f"{source_type}.{source_field}", f"{target_type}.{target_field}"
        return self.add_lineage(up, transformation, down, upstream_kind="field",
                                downstream_kind="field", recorded_by=recorded_by)

    def _lineage_start_nodes(self, target: str) -> list[str]:
        """Changing an object changes all its fields; changing a field changes
        whatever consumes its whole parent object."""
        starts = [target]
        if target in self.object_types:
            prefix = target + "."
            for edge in self.lineage_edges:
                if edge["upstream"].startswith(prefix) and edge["upstream"] not in starts:
                    starts.append(edge["upstream"])
        elif "." in target and target.split(".", 1)[0] in self.object_types:
            starts.append(target.split(".", 1)[0])
        return starts

    def impact_report(self, target: str, max_depth: int | None = None) -> list[dict[str, Any]]:
        """Breadth-first impact analysis with kind, hop depth and the
        transformation that carried the dependency, for every downstream node."""
        if max_depth is not None and max_depth < 1:
            return []
        starts = self._lineage_start_nodes(target)
        visited = set(starts)
        queue = [(s, 0, [s]) for s in starts]
        report: list[dict[str, Any]] = []
        while queue:
            current, depth, path = queue.pop(0)
            if max_depth is not None and depth >= max_depth:
                continue
            for edge in self.lineage_edges:
                if edge["upstream"] != current:
                    continue
                ds = edge["downstream"]
                if ds in visited:
                    continue
                visited.add(ds)
                kind = edge.get("downstream_kind") or self._lineage_node_kind(ds, None, "consumer")
                report.append({"node": ds, "kind": kind, "depth": depth + 1,
                               "via": edge["transformation"], "path": path + [ds]})
                queue.append((ds, depth + 1, path + [ds]))
        return report

    def impact_analysis(self, target: str) -> list[str]:
        """Given an upstream object or field, list all downstream consumers/objects/metrics."""
        return [r["node"] for r in self.impact_report(target)]

    def upstream_lineage(self, target: str) -> list[dict[str, Any]]:
        """Provenance: every upstream node (with the transformation) that feeds target."""
        visited = {target}
        queue = [(target, 0)]
        out: list[dict[str, Any]] = []
        while queue:
            current, depth = queue.pop(0)
            for edge in self.lineage_edges:
                if edge["downstream"] == current and edge["upstream"] not in visited:
                    up = edge["upstream"]
                    visited.add(up)
                    kind = edge.get("upstream_kind") or self._lineage_node_kind(up, None, "source")
                    out.append({"node": up, "kind": kind, "depth": depth + 1, "via": edge["transformation"]})
                    queue.append((up, depth + 1))
        return out

    def execute_action(self, action_name: str, principal: str, object_pk: str, parameters: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
        if action_name not in self.action_types:
            raise PolicyError(f"Action type '{action_name}' not registered.")
        at = self.action_types[action_name]
        obj = self.get_object(at.object_type, object_pk)
        if not obj:
            raise PolicyError(f"Target object '{object_pk}' of type '{at.object_type}' not found.")

        # Validate parameters
        for p_name, p_type in at.parameters.items():
            if p_name not in parameters:
                raise PolicyError(f"Missing parameter '{p_name}' for action '{action_name}'.")
            _check_value_type(f"Parameter '{p_name}'", p_type, parameters[p_name], PolicyError)
        extra = sorted(set(parameters) - set(at.parameters))
        if extra:
            raise PolicyError(f"Unknown parameters for action '{action_name}': {', '.join(extra)}")

        # Check preconditions
        for pre in at.preconditions:
            if not pre(obj, parameters):
                raise PolicyError(f"Precondition failed for action '{action_name}'.")

        # Check policies (RBAC/ABAC)
        for pol in at.policy_checks:
            if not pol(obj, parameters, principal):
                raise PolicyError(f"Policy access denied for principal '{principal}' on action '{action_name}'.")

        result_preview = {"action": action_name, "object_type": at.object_type, "object_pk": object_pk, "principal": principal, "parameters": parameters, "status": "simulated" if dry_run else "committed"}

        if not dry_run:
            if at.executor:
                at.executor(obj, parameters)
            self._append_audit_log(action_name, principal, object_pk, parameters)

        return result_preview

    def _append_audit_log(self, action_name: str, principal: str, object_pk: str, parameters: dict[str, Any]) -> None:
        prev_hash = self.audit_log[-1]["hash"] if self.audit_log else "0" * 64
        entry = {
            "timestamp": time.time(),
            "action": action_name,
            "principal": principal,
            "object_pk": object_pk,
            "parameters": parameters,
            "prev_hash": prev_hash
        }
        canonical_str = json.dumps(entry, sort_keys=True)
        entry["hash"] = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
        self.audit_log.append(entry)
        self.save()

    def verify_audit_log(self) -> bool:
        prev_hash = "0" * 64
        for entry in self.audit_log:
            if entry["prev_hash"] != prev_hash:
                return False
            check_entry = dict(entry)
            expected_hash = check_entry.pop("hash")
            canonical_str = json.dumps(check_entry, sort_keys=True)
            if hashlib.sha256(canonical_str.encode("utf-8")).hexdigest() != expected_hash:
                return False
            prev_hash = expected_hash
        return True

    def search_objects(self, object_type: str, filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        objs = self.objects.get(object_type, {}).values()
        if not filters:
            return list(objs)
        results = []
        for obj in objs:
            match = True
            for k, v in filters.items():
                if obj.get(k) != v:
                    match = False
                    break
            if match:
                results.append(obj)
        return results

    def traverse_links(self, object_type: str, pk_value: str, link_type_name: str | None = None, depth: int = 1) -> list[dict[str, Any]]:
        """Traverse object graph via links up to given depth."""
        if depth < 1:
            return []
        visited_links = set()
        current_layer = [(object_type, str(pk_value))]
        result_objects = []
        seen_nodes = {(object_type, str(pk_value))}

        for _ in range(depth):
            next_layer = []
            for src_type, src_pk in current_layer:
                for lk in self.links:
                    if link_type_name and lk["link_type"] != link_type_name:
                        continue
                    if lk["source_type"] == src_type and lk["source_pk"] == src_pk:
                        tgt = (lk["target_type"], lk["target_pk"])
                        if tgt not in seen_nodes:
                            seen_nodes.add(tgt)
                            next_layer.append(tgt)
                            obj_data = self.get_object(tgt[0], tgt[1])
                            if obj_data:
                                result_objects.append(obj_data)
                    elif lk["target_type"] == src_type and lk["target_pk"] == src_pk:
                        src = (lk["source_type"], lk["source_pk"])
                        if src not in seen_nodes:
                            seen_nodes.add(src)
                            next_layer.append(src)
                            obj_data = self.get_object(src[0], src[1])
                            if obj_data:
                                result_objects.append(obj_data)
            current_layer = next_layer
        return result_objects

    def compute_metric(self, metric_name: str, pk_value: str) -> Any:
        if metric_name not in self.metric_definitions:
            raise OntologyError(f"Metric '{metric_name}' not registered.")
        m = self.metric_definitions[metric_name]
        obj = self.get_object(m.object_type, pk_value)
        if not obj:
            raise OntologyError(f"Object '{pk_value}' of type '{m.object_type}' not found for metric computation.")
        return m.expression_fn(obj)

    def _seed_default_domain(self) -> None:
        """Seed the ontology with Cumulus Vault domain: Vault, SecretMetadata, KeyVersion, AccessPolicy, AuditEvent."""
        self.register_object_type(ObjectType("Vault", "vault_id", {"vault_id": "str", "name": "str", "created_at": "float"}))
        self.register_object_type(ObjectType("SecretMetadata", "secret_name", {"secret_name": "str", "version_count": "int", "status": "str"}))
        self.register_object_type(ObjectType("KeyVersion", "key_id", {"key_id": "str", "rotation_age_days": "int", "algorithm": "str"}))
        self.register_object_type(ObjectType("AccessPolicy", "policy_id", {"policy_id": "str", "principal": "str", "permissions": "str"}))
        self.register_object_type(ObjectType("AuditEvent", "event_id", {"event_id": "str", "action": "str", "timestamp": "float"}))

        self.register_link_type(LinkType("Vault-contains-SecretMetadata", "Vault", "SecretMetadata", "one-to-many"))
        self.register_link_type(LinkType("SecretMetadata-has-KeyVersion", "SecretMetadata", "KeyVersion", "one-to-many"))
        self.register_link_type(LinkType("AccessPolicy-governs-Vault", "AccessPolicy", "Vault", "many-to-one"))

        self._bind_domain_behaviour()

        # Add initial lineage
        self.add_lineage("Vault Storage Files", "Vault Initialization", "Vault")
        self.add_lineage("Vault", "Secret Encryption Engine", "SecretMetadata")
        self.add_lineage("SecretMetadata", "Key Rotation Scheduler", "KeyVersion")
        # Field-level lineage feeding the governed metrics, and their agent consumers
        self.add_lineage("KeyVersion.rotation_age_days", "rotation_age metric", "rotation_age")
        self.add_lineage("AccessPolicy.permissions", "access_count metric", "access_count")
        self.add_lineage("rotation_age", "Ontology agent query surface", "AI Agents")
        self.add_lineage("access_count", "Ontology agent query surface", "AI Agents")

    def _bind_domain_behaviour(self) -> None:
        """Bind the built-in metrics and actions. They hold callables, so they
        are not stored in the JSON file and must be re-bound after every load."""
        self.register_metric(MetricDefinition("rotation_age", "KeyVersion", "Age of key version in days", lambda obj: obj.get("rotation_age_days", 0)))
        self.register_metric(MetricDefinition("access_count", "AccessPolicy", "Access permission scope count", lambda obj: len(obj.get("permissions", ""))))

        self.register_action(ActionType("rotate_key_metadata", "KeyVersion", {"new_age": "int"},
            preconditions=[lambda obj, params: params["new_age"] >= 0],
            policy_checks=[lambda obj, params, principal: principal.startswith("admin")],
            executor=lambda obj, params: obj.update({"rotation_age_days": params["new_age"]})
        ))
        self.register_action(ActionType("grant_access", "AccessPolicy", {"new_perms": "str"},
            policy_checks=[lambda obj, params, principal: "admin" in principal],
            executor=lambda obj, params: obj.update({"permissions": params["new_perms"]})
        ))
        self.register_action(ActionType("revoke_access", "AccessPolicy", {},
            policy_checks=[lambda obj, params, principal: "admin" in principal],
            executor=lambda obj, params: obj.update({"permissions": ""})
        ))

    def save(self) -> None:
        if not self.persistence_path:
            return
        data = {
            "object_types": {k: {"name": v.name, "primary_key": v.primary_key, "properties": v.properties, "schema_version": v.schema_version, "metadata": v.metadata, "deprecated": v.deprecated} for k, v in self.object_types.items()},
            "link_types": {k: {"name": v.name, "source_type": v.source_type, "target_type": v.target_type, "cardinality": v.cardinality, "metadata": v.metadata} for k, v in self.link_types.items()},
            "objects": self.objects,
            "links": self.links,
            "lineage_edges": self.lineage_edges,
            "audit_log": self.audit_log,
            "schema_history": self.schema_history,
        }
        self.persistence_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.persistence_path.with_name(self.persistence_path.name + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.persistence_path)
        except BaseException:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            raise

    def load(self) -> None:
        if not self.persistence_path or not self.persistence_path.exists():
            return
        with open(self.persistence_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k, v in data.get("object_types", {}).items():
            self.object_types[k] = ObjectType(
                name=v["name"],
                primary_key=v["primary_key"],
                properties=v["properties"],
                schema_version=v.get("schema_version", 1),
                metadata=v.get("metadata", {}),
                deprecated=v.get("deprecated", False)
            )
        for k, v in data.get("link_types", {}).items():
            self.link_types[k] = LinkType(
                name=v["name"],
                source_type=v["source_type"],
                target_type=v["target_type"],
                cardinality=v["cardinality"],
                metadata=v.get("metadata", {})
            )
        self.objects = data.get("objects", {})
        self.links = data.get("links", [])
        self.lineage_edges = data.get("lineage_edges", [])
        self.audit_log = data.get("audit_log", [])
        self.schema_history = data.get("schema_history", [])
        if not self.object_types:
            self._seed_default_domain()
        else:
            # Re-bind built-in metrics/actions only where the persisted schema still
            # has their object types; never overwrite persisted data.
            needed = {"KeyVersion", "AccessPolicy"}
            if needed <= set(self.object_types):
                self._bind_domain_behaviour()
