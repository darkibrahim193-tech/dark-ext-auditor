"""Data models shared by every DARK-EXT-AUDITOR module."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class PermissionFinding:
    name: str
    severity: str  # LOW / MEDIUM / HIGH / CRITICAL
    points: int
    explanation: str
    can: str
    optional: bool = False
    known: bool = True


@dataclass
class HostFinding:
    pattern: str
    severity: str
    points: int
    explanation: str
    can: str
    optional: bool = False
    source: str = "host_permissions"  # or permissions/content_scripts


@dataclass
class ComboFinding:
    name: str
    severity: str
    points: int
    explanation: str


@dataclass
class CodeIndicator:
    category: str
    severity: str
    file: str
    line: int
    snippet: str
    explanation: str


@dataclass
class ScoreItem:
    category: str
    label: str
    points: int


@dataclass
class ManifestInfo:
    name: str = "Unknown extension"
    version: str = "unknown"
    description: str = ""
    manifest_version: int | None = None
    permissions: list[str] = field(default_factory=list)
    optional_permissions: list[str] = field(default_factory=list)
    host_permissions: list[str] = field(default_factory=list)
    optional_host_permissions: list[str] = field(default_factory=list)
    content_script_matches: list[str] = field(default_factory=list)
    content_scripts: list[dict[str, Any]] = field(default_factory=list)
    background: dict[str, Any] = field(default_factory=dict)
    web_accessible_resources: list[str] = field(default_factory=list)
    externally_connectable: dict[str, Any] = field(default_factory=dict)
    content_security_policy: Any = None
    update_url: str = ""
    default_locale: str = ""
    warnings: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditResult:
    source: str
    source_type: str  # folder / zip / crx / xpi
    manifest: ManifestInfo
    permission_findings: list[PermissionFinding] = field(default_factory=list)
    host_findings: list[HostFinding] = field(default_factory=list)
    combos: list[ComboFinding] = field(default_factory=list)
    indicators: list[CodeIndicator] = field(default_factory=list)
    external_domains: list[str] = field(default_factory=list)
    data_access: list[str] = field(default_factory=list)
    score: int = 0
    level: str = "LOW"
    score_breakdown: list[ScoreItem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files_scanned: int = 0
    js_files_scanned: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # The raw manifest can be large; keep it, it is useful in JSON reports,
        # but drop nothing silently.
        return data


@dataclass
class AuditError:
    source: str
    error: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
