#!/usr/bin/env python3
# Copyright (c) 2027 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""
Athena v3.0 - Clean Extension & Plugin Hooks (Community Core -> v3 Premium Boundary)

Provides lightweight, zero-dependency Python stdlib protocols and a thread-safe
ExtensionRegistry so Athena v3.0 Community stays 100% MIT pure-stdlib while
Athena v3 Premium (or third-party enterprise plugins) can cleanly attach:
  - StorageBackend   : PostgreSQL / clustered storage adapter replacing SQLite
  - AlertSink        : Slack, Microsoft Teams, Discord, SMTP Email, Webhook alerts
  - ReportExporter   : White-label PDF / DOCX executive & compliance report renderers
  - TenantResolver   : Multi-tenant workspace & RBAC identity resolution
  - ComplianceMapper : NIS2, ISO 27001, SOC 2, GDPR, and OWASP control mapping

Uses only the Python standard library.
"""

from __future__ import annotations

import importlib
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

DEFAULT_WORKSPACE_ID = "default"


@dataclass(frozen=True)
class TenantContext:
    """Represents the active workspace & operator role for a request or CLI run."""

    workspace_id: str = DEFAULT_WORKSPACE_ID
    actor: str = "local-operator"
    role: str = "admin"
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class TenantResolver(Protocol):
    """Resolves request headers or CLI environment into a TenantContext."""

    def resolve(self, headers: dict[str, str] | None = None) -> TenantContext: ...


@runtime_checkable
class AlertSink(Protocol):
    """Receives newly created or escalated SOC incidents and critical alerts."""

    name: str

    def emit_incident(self, incident: dict[str, Any], context: TenantContext | None = None) -> bool: ...


@runtime_checkable
class ReportExporter(Protocol):
    """Renders an incident, audit, or compliance bundle into a target output format."""

    format_name: str
    content_type: str

    def render(self, payload: dict[str, Any], context: TenantContext | None = None) -> bytes: ...


@runtime_checkable
class ComplianceMapper(Protocol):
    """Maps normalized findings and MITRE IDs to regulatory/compliance controls."""

    framework: str

    def map_finding(self, finding: dict[str, Any]) -> list[dict[str, str]]: ...


@runtime_checkable
class StorageBackend(Protocol):
    """Core persistence contract implemented by HistoryStore (SQLite) and Premium backends."""

    def insert_job(self, job: dict[str, Any], workspace_id: str = DEFAULT_WORKSPACE_ID) -> None: ...
    def finalize_job(self, job: dict[str, Any]) -> dict[str, Any]: ...
    def get_job(self, job_id: str, workspace_id: str | None = None) -> dict[str, Any] | None: ...
    def list_history(
        self,
        team: str | None = None,
        query: str | None = None,
        limit: int = 40,
        workspace_id: str = DEFAULT_WORKSPACE_ID,
    ) -> list[dict[str, Any]]: ...
    def insert_audit(self, audit: dict[str, Any], workspace_id: str = DEFAULT_WORKSPACE_ID) -> None: ...
    def get_audit(self, audit_id: str, workspace_id: str | None = None) -> dict[str, Any] | None: ...
    def list_audits(self, limit: int = 20, workspace_id: str = DEFAULT_WORKSPACE_ID) -> list[dict[str, Any]]: ...
    def count_stats(self, workspace_id: str = DEFAULT_WORKSPACE_ID) -> dict[str, Any]: ...
    def close(self) -> None: ...


class DefaultTenantResolver:
    """Community single-tenant resolver returning the 'default' workspace."""

    def resolve(self, headers: dict[str, str] | None = None) -> TenantContext:
        ws = os.environ.get("ATHENA_WORKSPACE_ID", "").strip() or DEFAULT_WORKSPACE_ID
        if headers:
            hdr_ws = (headers.get("X-Athena-Workspace") or headers.get("x-athena-workspace") or "").strip()
            if hdr_ws:
                ws = hdr_ws
        return TenantContext(workspace_id=ws, actor="local-operator", role="admin")


class NoOpAlertSink:
    """Default zero-overhead Community alert sink."""

    name = "noop"

    def emit_incident(self, incident: dict[str, Any], context: TenantContext | None = None) -> bool:
        return True


class NoOpComplianceMapper:
    """Default zero-overhead Community compliance mapper."""

    framework = "none"

    def map_finding(self, finding: dict[str, Any]) -> list[dict[str, str]]:
        return []


class ExtensionRegistry:
    """Thread-safe registry managing pluggable hooks for Athena Core and v3 Premium."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tenant_resolver: TenantResolver = DefaultTenantResolver()
        self._alert_sinks: list[AlertSink] = []
        self._report_exporters: dict[str, ReportExporter] = {}
        self._compliance_mappers: dict[str, ComplianceMapper] = {}
        self._storage_factory: Any = None
        self._loaded_modules: list[str] = []

    def reset(self) -> None:
        """Restores Community defaults (useful for isolated tests)."""
        with self._lock:
            self._tenant_resolver = DefaultTenantResolver()
            self._alert_sinks.clear()
            self._report_exporters.clear()
            self._compliance_mappers.clear()
            self._storage_factory = None
            self._loaded_modules.clear()

    def set_tenant_resolver(self, resolver: TenantResolver) -> None:
        with self._lock:
            self._tenant_resolver = resolver

    def resolve_tenant(self, headers: dict[str, str] | None = None) -> TenantContext:
        with self._lock:
            resolver = self._tenant_resolver
        return resolver.resolve(headers)

    def register_alert_sink(self, sink: AlertSink) -> None:
        with self._lock:
            if not any(getattr(s, "name", "") == getattr(sink, "name", "") and s is sink for s in self._alert_sinks):
                self._alert_sinks.append(sink)

    def list_alert_sinks(self) -> list[AlertSink]:
        with self._lock:
            return list(self._alert_sinks)

    def dispatch_incident(self, incident: dict[str, Any], context: TenantContext | None = None) -> list[dict[str, Any]]:
        """Dispatches an incident to all registered AlertSinks safely (never raises on sink failure)."""
        sinks = self.list_alert_sinks()
        outcomes: list[dict[str, Any]] = []
        for sink in sinks:
            sink_name = getattr(sink, "name", sink.__class__.__name__)
            try:
                ok = bool(sink.emit_incident(incident, context=context))
                outcomes.append({"sink": sink_name, "ok": ok, "error": None})
            except Exception as exc:
                outcomes.append({"sink": sink_name, "ok": False, "error": str(exc)})
        return outcomes

    def register_report_exporter(self, exporter: ReportExporter) -> None:
        fmt = str(getattr(exporter, "format_name", "")).strip().lower()
        if not fmt:
            raise ValueError("ReportExporter must define a non-empty format_name")
        with self._lock:
            self._report_exporters[fmt] = exporter

    def get_report_exporter(self, format_name: str) -> ReportExporter | None:
        with self._lock:
            return self._report_exporters.get(format_name.strip().lower())

    def list_report_formats(self) -> list[str]:
        with self._lock:
            return sorted(self._report_exporters.keys())

    def register_compliance_mapper(self, mapper: ComplianceMapper) -> None:
        fw = str(getattr(mapper, "framework", "")).strip().upper()
        if not fw:
            raise ValueError("ComplianceMapper must define a non-empty framework")
        with self._lock:
            self._compliance_mappers[fw] = mapper

    def map_finding_compliance(self, finding: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
        with self._lock:
            mappers = dict(self._compliance_mappers)
        mapped: dict[str, list[dict[str, str]]] = {}
        for fw, mapper in mappers.items():
            try:
                controls = mapper.map_finding(finding)
                if controls:
                    mapped[fw] = controls
            except Exception:
                continue
        return mapped

    def set_storage_factory(self, factory: Any) -> None:
        """Registers an optional custom StorageBackend factory (e.g. PostgreSQL in v3 Premium)."""
        with self._lock:
            self._storage_factory = factory

    def get_storage_factory(self) -> Any:
        with self._lock:
            return self._storage_factory

    def load_configured_extensions(self, module_spec: str | None = None) -> list[str]:
        """
        Optionally loads comma-separated extension modules from ATHENA_EXTENSIONS.
        Each module may define `register(registry: ExtensionRegistry) -> None`.
        """
        raw = module_spec if module_spec is not None else os.environ.get("ATHENA_EXTENSIONS", "")
        loaded: list[str] = []
        for token in raw.split(","):
            mod_name = token.strip()
            if not mod_name:
                continue
            with self._lock:
                if mod_name in self._loaded_modules:
                    continue
            mod = importlib.import_module(mod_name)
            reg_fn = getattr(mod, "register", None)
            if callable(reg_fn):
                reg_fn(self)
            with self._lock:
                self._loaded_modules.append(mod_name)
            loaded.append(mod_name)
        return loaded

    def status_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "tenant_resolver": self._tenant_resolver.__class__.__name__,
                "alert_sinks": [getattr(s, "name", s.__class__.__name__) for s in self._alert_sinks],
                "report_exporters": sorted(self._report_exporters.keys()),
                "compliance_mappers": sorted(self._compliance_mappers.keys()),
                "custom_storage": self._storage_factory is not None,
                "loaded_modules": list(self._loaded_modules),
            }


_REGISTRY = ExtensionRegistry()


def get_registry() -> ExtensionRegistry:
    """Returns the process-wide ExtensionRegistry singleton."""
    return _REGISTRY
