"""Transparent 0-100 risk scoring.

Thresholds: 0-19 LOW, 20-44 MEDIUM, 45-69 HIGH, 70-100 CRITICAL.
Category caps stop one category from silently dominating; when a cap
or the 100-point ceiling cuts points, an explicit negative adjustment
line is added so the breakdown always sums exactly to the score.
"""

from __future__ import annotations

from urllib.parse import urlparse

from .codescan import CATEGORY_INFO
from .models import (CodeIndicator, ComboFinding, HostFinding, ManifestInfo,
                     PermissionFinding, ScoreItem)

CAPS = {
    "permissions": 40,
    "host access": 20,
    "risky combinations": 25,
    "code indicators": 25,
    "manifest risks": 10,
}
# Per-category caps inside code indicators (e.g. 50 evals != 50x points).
CODE_CATEGORY_CAPS = {
    "eval": 8, "function-constructor": 8, "remote-script": 16,
    "import-scripts-remote": 16, "network-external": 9,
    "document-cookie": 10, "keyboard-listener": 6,
    "keyboard-near-input": 12, "obfuscation": 9,
    "hardcoded-url": 3, "hardcoded-ip": 6,
}

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def level_for_score(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 45:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def manifest_risk_items(manifest: ManifestInfo) -> list[ScoreItem]:
    items: list[ScoreItem] = []
    csp = manifest.content_security_policy
    csp_text = ""
    if isinstance(csp, str):
        csp_text = csp
    elif isinstance(csp, dict):
        csp_text = " ".join(str(v) for v in csp.values())
    if "unsafe-eval" in csp_text:
        items.append(ScoreItem("manifest risks",
                               "CSP allows 'unsafe-eval' (code from strings)", 6))
    if "unsafe-inline" in csp_text:
        items.append(ScoreItem("manifest risks",
                               "CSP allows 'unsafe-inline' scripts", 4))
    if "http://" in csp_text:
        items.append(ScoreItem("manifest risks",
                               "CSP allows plain-HTTP script sources", 4))

    externally = manifest.externally_connectable or {}
    matches = externally.get("matches") if isinstance(externally, dict) else None
    ids = externally.get("ids") if isinstance(externally, dict) else None
    if isinstance(matches, list) and any(
            isinstance(m, str) and ("<all_urls>" in m or "*://*/*" in m) for m in matches):
        items.append(ScoreItem("manifest risks",
                               "externally_connectable: any website can message it", 8))
    elif isinstance(ids, list) and "*" in ids:
        items.append(ScoreItem("manifest risks",
                               "externally_connectable: ANY other extension/app can message it (ids: *)", 8))
    elif externally:
        items.append(ScoreItem("manifest risks",
                               "externally_connectable is set (websites/apps can message it)", 3))

    if manifest.web_accessible_resources:
        broad = any("<all_urls>" in r or "*://*/*" in r
                    for r in manifest.web_accessible_resources)
        items.append(ScoreItem(
            "manifest risks",
            "web_accessible_resources exposed to all sites" if broad
            else "web_accessible_resources exposed to websites",
            5 if broad else 2))

    if manifest.update_url:
        host = (urlparse(manifest.update_url).hostname or "").lower()
        official = host == "google.com" or host.endswith(".google.com") \
            or host == "mozilla.org" or host.endswith(".mozilla.org")
        if not official:
            items.append(ScoreItem(
                "manifest risks",
                f"update_url points outside the official store: {manifest.update_url}", 5))
    if manifest.background.get("persistent") is True:
        items.append(ScoreItem("manifest risks",
                               "Persistent background page (always running, MV2)", 3))
    return items


def compute_score(
    permissions: list[PermissionFinding],
    hosts: list[HostFinding],
    combos: list[ComboFinding],
    indicators: list[CodeIndicator],
    manifest: ManifestInfo,
) -> tuple[int, str, list[ScoreItem]]:
    breakdown: list[ScoreItem] = []

    for finding in permissions:
        points = finding.points
        label = f"Permission: {finding.name}"
        if finding.optional:
            points = max(1, round(points / 2))
            label += " (optional, half points)"
        breakdown.append(ScoreItem("permissions", label, points))

    seen_hosts: set[str] = set()
    for host in hosts:
        key = host.pattern.lower()
        if key in seen_hosts:
            continue
        seen_hosts.add(key)
        points = host.points
        label = f"Host access: {host.pattern} ({host.source})"
        if host.optional:
            points = max(1, round(points / 2))
            label += " (optional, half points)"
        breakdown.append(ScoreItem("host access", label, points))

    for combo in combos:
        breakdown.append(ScoreItem("risky combinations",
                                   f"Combination: {combo.name}", combo.points))

    by_category: dict[str, int] = {}
    for indicator in indicators:
        by_category[indicator.category] = by_category.get(indicator.category, 0) + 1
    for category, count in sorted(by_category.items()):
        _severity, per_finding, _expl = CATEGORY_INFO[category]
        raw = per_finding * count
        capped = min(raw, CODE_CATEGORY_CAPS.get(category, raw))
        label = f"Code indicator: {category} x{count}"
        if capped < raw:
            label += f" (capped from {raw})"
        breakdown.append(ScoreItem("code indicators", label, capped))

    breakdown.extend(manifest_risk_items(manifest))

    # Category caps, shown as explicit negative adjustments.
    for category, cap in CAPS.items():
        total = sum(i.points for i in breakdown if i.category == category)
        if total > cap:
            breakdown.append(ScoreItem(
                category, f"Category cap adjustment (max {cap} for {category})",
                cap - total))

    total = sum(i.points for i in breakdown)
    if total > 100:
        breakdown.append(ScoreItem("total", "Ceiling adjustment (score max 100)", 100 - total))
        total = 100
    if total < 0:
        total = 0
    return total, level_for_score(total), breakdown
