"""Permission knowledge base loader and host-pattern classification."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from pathlib import Path

from .models import HostFinding, PermissionFinding

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# Match patterns that mean "every site".
ALL_HOSTS_PATTERNS = {
    "<all_urls>", "*://*/*", "*://*/", "http://*/*", "https://*/*",
    "*://*", "http://*", "https://*",
}
BROAD_SCHEME_PATTERNS = {"http://*/*", "https://*/*", "file:///*", "ftp://*/*"}


def _load_kb() -> dict:
    """Load data/permissions.json from the package, else the repo data/ copy."""
    try:
        text = (
            resources.files("dark_ext_auditor")
            .joinpath("data/permissions.json")
            .read_text(encoding="utf-8")
        )
        return json.loads(text)
    except (FileNotFoundError, ModuleNotFoundError, TypeError, ValueError):
        pass
    for candidate in (
        Path(__file__).resolve().parents[2] / "data" / "permissions.json",
        Path.cwd() / "data" / "permissions.json",
    ):
        if candidate.is_file():
            return json.loads(candidate.read_text(encoding="utf-8"))
    return {"permissions": {}}


@lru_cache(maxsize=1)
def knowledge_base() -> dict[str, dict]:
    return _load_kb().get("permissions", {})


def is_host_pattern(value: str) -> bool:
    """True if a manifest permission entry is really a host match pattern."""
    return value == "<all_urls>" or "://" in value


def is_all_hosts(pattern: str) -> bool:
    p = pattern.strip().lower()
    if p in {"<all_urls>", "*://*/*", "*://*"}:
        return True
    # *://*.example.com/* is one domain family, not all hosts.
    return p in ALL_HOSTS_PATTERNS and "*." not in p


def classify_host_pattern(pattern: str, optional: bool = False,
                          source: str = "host_permissions") -> HostFinding:
    p = pattern.strip()
    low = p.lower()
    kb = knowledge_base()
    if low in kb and is_host_pattern(low):
        entry = kb[low]
        return HostFinding(p, entry["severity"], int(entry["points"]),
                           entry["explanation"], entry["can"], optional, source)
    if is_all_hosts(low):
        return HostFinding(p, "CRITICAL", 20,
                           "Can access every website you visit.",
                           "see and change data on every website you visit",
                           optional, source)
    if low.startswith("file://"):
        return HostFinding(p, "HIGH", 14,
                           "Can read local files through file:// URLs.",
                           "read local files via file:// URLs", optional, source)
    if "://*/*" in low or low.endswith("://*/*"):
        return HostFinding(p, "HIGH", 14,
                           "Can access all sites over this scheme.",
                           "see and change data on all sites over this scheme",
                           optional, source)
    if "://*." in low:
        return HostFinding(p, "MEDIUM", 7,
                           "Can access all subdomains of one site family.",
                           f"see and change data on subdomains in {p}",
                           optional, source)
    if "://*" in low:
        return HostFinding(p, "MEDIUM", 7,
                           "Can access a broad set of sites matching this pattern.",
                           f"see and change data on sites matching {p}",
                           optional, source)
    return HostFinding(p, "LOW", 3,
                       "Can access one specific site/pattern.",
                       f"see and change data on {p}", optional, source)


def describe_permission(name: str, optional: bool = False) -> PermissionFinding:
    entry = knowledge_base().get(name)
    if entry is None:
        return PermissionFinding(
            name=name, severity="MEDIUM", points=5,
            explanation=("Unknown / uncommon permission. The auditor has no "
                         "plain-language entry for it, so treat it with caution "
                         "and check the browser documentation."),
            can=f"use the '{name}' permission (unknown to this auditor)",
            optional=optional, known=False,
        )
    return PermissionFinding(
        name=name, severity=entry["severity"], points=int(entry["points"]),
        explanation=entry["explanation"], can=entry["can"],
        optional=optional, known=True,
    )
