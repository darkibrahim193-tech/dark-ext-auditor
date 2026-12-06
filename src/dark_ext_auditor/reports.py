"""Console (boxed, coloured), JSON and single-file HTML reports.

Security note: every extension-controlled string in the HTML report is
escaped with html.escape, so a malicious extension name such as
<script>... cannot turn the report itself into an XSS payload.
The HTML file has no external resources and no JavaScript.
"""

from __future__ import annotations

import html
import json
import re
import textwrap
import unicodedata

from . import __version__
from .models import AuditError, AuditResult

WIDTH = 78  # default box width; CLI narrows it for phone terminals
MIN_WIDTH = 44
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _display_width(text: str) -> int:
    """Terminal cell width, ignoring ANSI codes, counting wide chars as 2."""
    width = 0
    for char in _ANSI_RE.sub("", text):
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def _effective_points(points: int, optional: bool) -> int:
    """Points actually scored (optional access counts half)."""
    return max(1, round(points / 2)) if optional else points
_COLORS = {
    "LOW": "\033[32m", "MEDIUM": "\033[33m",
    "HIGH": "\033[91m", "CRITICAL": "\033[1;31m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_CYAN = "\033[36m"


def risk_bar(score: int, width: int = 30) -> str:
    filled = round(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def _box(title: str, body_lines: list[str], use_color: bool,
         width: int = WIDTH) -> list[str]:
    width = max(MIN_WIDTH, width)
    inner = width - 4
    lines = ["┌" + "─" * (width - 2) + "┐"]
    title_text = f" {title} "
    if use_color:
        title_text = f"{_BOLD}{_CYAN}{title_text}{_RESET}"
    lines.append("│" + _pad(title_text, width - 2) + "│")
    lines.append("├" + "─" * (width - 2) + "┤")
    for raw in body_lines:
        if raw == "":
            lines.append("│" + " " * (width - 2) + "│")
            continue
        # Wrap on visible text; ANSI codes ride along inside a line and
        # padding is display-width aware, so borders stay aligned.
        for wrapped in textwrap.wrap(raw, width=inner,
                                     break_long_words=True,
                                     break_on_hyphens=False) or [""]:
            lines.append("│ " + _pad(wrapped, inner) + " │")
    lines.append("└" + "─" * (width - 2) + "┘")
    return lines


def render_console(results: list[AuditResult], errors: list[AuditError],
                   use_color: bool = True, quiet: bool = False,
                   width: int = WIDTH) -> str:
    """Boxed console report. ``width`` narrows boxes for phone terminals."""
    out: list[str] = []
    for result in results:
        m = result.manifest
        if quiet:
            out.append(
                f"[{result.level}] {m.name} v{m.version} - "
                f"score {result.score}/100 - {result.source}"
            )
            continue
        header = [
            f"Name        : {m.name}",
            f"Version     : {m.version}   Manifest: V{m.manifest_version or '?'}   "
            f"Source type: {result.source_type}",
            f"Source      : {result.source}",
        ]
        if m.description:
            header.append(f"Description : {m.description}")
        header.append(f"Files       : {result.files_scanned} total, "
                      f"{result.js_files_scanned} JS/HTML scanned (static only, never executed)")
        if m.update_url:
            header.append(f"Update URL  : {m.update_url}")
        out += _box("EXTENSION", header, use_color, width)

        level_text = (f"{_COLORS[result.level]}{result.level}{_RESET}"
                      if use_color else result.level)
        bar_width = 30 if width >= 70 else 16
        risk_lines = [
            f"Risk score  : {result.score}/100  "
            f"[{risk_bar(result.score, bar_width)}]  {level_text}",
            "Thresholds  : 0-19 LOW | 20-44 MEDIUM | 45-69 HIGH | 70-100 CRITICAL",
            "",
            "Score breakdown (transparent, sums to the score):",
        ]
        for item in result.score_breakdown:
            sign = "+" if item.points >= 0 else ""
            risk_lines.append(f"  {sign}{item.points:>3}  [{item.category}] {item.label}")
        if not result.score_breakdown:
            risk_lines.append("    0  No risk points. No special permissions found.")
        out += _box("RISK SCORE", risk_lines, use_color, width)

        access = ["This extension can:"] + [f"  - {line}" for line in result.data_access]
        out += _box("WHAT DATA CAN IT ACCESS?", access, use_color, width)

        perm_lines: list[str] = []
        if result.permission_findings:
            for f in result.permission_findings:
                tag = " (optional)" if f.optional else ""
                perm_lines.append(f"[{f.severity}] {f.name}{tag} "
                                  f"(+{_effective_points(f.points, f.optional)})")
                perm_lines.append(f"    {f.explanation}")
        else:
            perm_lines.append("No API permissions requested.")
        if result.host_findings:
            perm_lines.append("")
            perm_lines.append("Host / site access:")
            for h in result.host_findings:
                tag = " (optional)" if h.optional else ""
                perm_lines.append(f"[{h.severity}] {h.pattern}{tag} via {h.source} "
                                  f"(+{_effective_points(h.points, h.optional)})")
                perm_lines.append(f"    {h.explanation}")
        else:
            perm_lines.append("")
            perm_lines.append("Host / site access: none requested.")
        out += _box("PERMISSIONS EXPLAINED", perm_lines, use_color, width)

        if result.combos:
            combo_lines: list[str] = []
            for combo in result.combos:
                combo_lines.append(f"[{combo.severity}] {combo.name} (+{combo.points})")
                combo_lines.append(f"    {combo.explanation}")
            out += _box("RISKY COMBINATIONS", combo_lines, use_color, width)

        code_lines = [
            "Pattern-based INDICATORS only - not proof of malice. "
            "Legitimate extensions can trigger some of these."
        ]
        if result.indicators:
            for ind in result.indicators:
                code_lines.append(f"[{ind.severity}] {ind.category}  {ind.file}:{ind.line}")
                code_lines.append(f"    {ind.snippet}")
        else:
            code_lines.append("No code indicators found in scanned JS/HTML files.")
        if result.external_domains:
            code_lines.append("")
            code_lines.append("External domains found in code:")
            code_lines += [f"  - {d}" for d in result.external_domains]
        out += _box("STATIC CODE INDICATORS", code_lines, use_color, width)

        detail: list[str] = []
        bg = result.manifest.background
        if bg:
            detail.append(f"Background: {json.dumps(bg, ensure_ascii=False)}")
        if result.manifest.content_scripts:
            detail.append(f"Content scripts: {len(result.manifest.content_scripts)} "
                          f"(matches: {', '.join(result.manifest.content_script_matches) or 'none'})")
        if result.manifest.web_accessible_resources:
            detail.append("Web-accessible resources: "
                          + "; ".join(result.manifest.web_accessible_resources))
        if result.manifest.externally_connectable:
            detail.append("Externally connectable: "
                          + json.dumps(result.manifest.externally_connectable, ensure_ascii=False))
        if result.manifest.content_security_policy is not None:
            detail.append("Content Security Policy: "
                          + json.dumps(result.manifest.content_security_policy, ensure_ascii=False))
        if result.warnings:
            detail.append("")
            detail.append("Warnings:")
            detail += [f"  - {w}" for w in result.warnings]
        if detail:
            out += _box("MANIFEST DETAILS", detail, use_color, width)
        out.append("")

    if len(results) > 1 or errors:
        summary = [f"{'LEVEL':<9} {'SCORE':>5}  EXTENSION"]
        for r in sorted(results, key=lambda x: -x.score):
            summary.append(f"{r.level:<9} {r.score:>5}  {r.manifest.name} v{r.manifest.version}")
        for err in errors:
            summary.append(f"{'ERROR':<9} {'-':>5}  {err.source}: {err.error}")
        if quiet:
            out += summary
        else:
            out += _box("BATCH SUMMARY", summary, use_color, width)
    elif errors:
        for err in errors:
            out.append(f"ERROR: {err.source}: {err.error}")

    return "\n".join(out)


def render_json(results: list[AuditResult], errors: list[AuditError]) -> str:
    payload = {
        "tool": "DARK-EXT-AUDITOR",
        "version": __version__,
        "developer": "DARK IBRAHIM",
        "note": ("Static analysis only. Code indicators are not proof of malice. "
                 "Extension code was never executed."),
        "results": [r.to_dict() for r in results],
        "errors": [e.to_dict() for e in errors],
        "summary": {
            "scanned": len(results),
            "errors": len(errors),
            "highest_level": max((r.level for r in results),
                                 key=lambda lv: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(lv),
                                 default=None),
            "highest_score": max((r.score for r in results), default=None),
        },
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(results: list[AuditResult], errors: list[AuditError]) -> str:
    sections: list[str] = []
    for r in results:
        m = r.manifest
        perm_rows = "".join(
            f"<tr><td>{_esc(f.name)}{' (optional)' if f.optional else ''}</td>"
            f"<td class='sev-{_esc(f.severity.lower())}'>{_esc(f.severity)}</td>"
            f"<td>+{_esc(_effective_points(f.points, f.optional))}</td>"
            f"<td>{_esc(f.explanation)}</td></tr>"
            for f in r.permission_findings
        ) or "<tr><td colspan='4'>No API permissions requested.</td></tr>"
        host_rows = "".join(
            f"<tr><td>{_esc(h.pattern)}{' (optional)' if h.optional else ''}</td>"
            f"<td class='sev-{_esc(h.severity.lower())}'>{_esc(h.severity)}</td>"
            f"<td>+{_esc(_effective_points(h.points, h.optional))}</td>"
            f"<td>{_esc(h.explanation)} (via {_esc(h.source)})</td></tr>"
            for h in r.host_findings
        ) or "<tr><td colspan='4'>No host access requested.</td></tr>"
        combo_items = "".join(
            f"<li><strong>[{_esc(c.severity)}] {_esc(c.name)} (+{_esc(c.points)})</strong>"
            f"<br>{_esc(c.explanation)}</li>"
            for c in r.combos
        ) or "<li>No risky combinations detected.</li>"
        indicator_rows = "".join(
            f"<tr><td>{_esc(i.category)}</td>"
            f"<td class='sev-{_esc(i.severity.lower())}'>{_esc(i.severity)}</td>"
            f"<td>{_esc(i.file)}:{_esc(i.line)}</td><td><code>{_esc(i.snippet)}</code></td></tr>"
            for i in r.indicators
        ) or "<tr><td colspan='4'>No code indicators found.</td></tr>"
        breakdown_rows = "".join(
            f"<tr><td>{_esc(i.category)}</td><td>{_esc(i.label)}</td>"
            f"<td>{'+' if i.points >= 0 else ''}{_esc(i.points)}</td></tr>"
            for i in r.score_breakdown
        ) or "<tr><td colspan='3'>No risk points.</td></tr>"
        access_items = "".join(f"<li>{_esc(line)}</li>" for line in r.data_access)
        domain_items = "".join(f"<li>{_esc(d)}</li>" for d in r.external_domains) \
            or "<li>None found.</li>"
        warning_items = "".join(f"<li>{_esc(w)}</li>" for w in r.warnings)
        detail_items = ""
        if m.update_url:
            detail_items += f"<li>Update URL: <code>{_esc(m.update_url)}</code></li>"
        if m.background:
            detail_items += ("<li>Background: <code>"
                             + _esc(json.dumps(m.background, ensure_ascii=False))
                             + "</code></li>")
        if m.content_scripts:
            detail_items += (f"<li>Content scripts: {_esc(len(m.content_scripts))} "
                             f"(matches: {_esc(', '.join(m.content_script_matches) or 'none')})</li>")
        if m.web_accessible_resources:
            detail_items += ("<li>Web-accessible resources: "
                             + _esc("; ".join(m.web_accessible_resources)) + "</li>")
        if m.externally_connectable:
            detail_items += ("<li>Externally connectable: <code>"
                             + _esc(json.dumps(m.externally_connectable, ensure_ascii=False))
                             + "</code></li>")
        if m.content_security_policy is not None:
            detail_items += ("<li>Content Security Policy: <code>"
                             + _esc(json.dumps(m.content_security_policy, ensure_ascii=False))
                             + "</code></li>")
        sections.append(f"""
<section class="card">
  <h2>{_esc(m.name)} <span class="muted">v{_esc(m.version)} · Manifest V{_esc(m.manifest_version or '?')}</span></h2>
  <p class="muted">{_esc(m.description)}</p>
  <p class="muted">Source: {_esc(r.source)} ({_esc(r.source_type)}) ·
     {_esc(r.files_scanned)} files, {_esc(r.js_files_scanned)} JS/HTML scanned statically</p>
  <div class="score sev-{_esc(r.level.lower())}">{_esc(r.score)}/100 — {_esc(r.level)}</div>
  <div class="bar"><div class="fill fill-{_esc(r.level.lower())}" style="width:{_esc(r.score)}%"></div></div>
  <h3>What data can it access?</h3><ul>{access_items}</ul>
  <h3>Permissions explained</h3>
  <table><tr><th>Permission</th><th>Severity</th><th>Points</th><th>Plain English</th></tr>{perm_rows}</table>
  <h3>Host / site access</h3>
  <table><tr><th>Pattern</th><th>Severity</th><th>Points</th><th>Plain English</th></tr>{host_rows}</table>
  <h3>Risky combinations</h3><ul>{combo_items}</ul>
  <h3>Static code indicators (not proof of malice)</h3>
  <table><tr><th>Indicator</th><th>Severity</th><th>Location</th><th>Snippet</th></tr>{indicator_rows}</table>
  <h3>External domains in code</h3><ul>{domain_items}</ul>
  <h3>Score breakdown</h3>
  <table><tr><th>Category</th><th>Item</th><th>Points</th></tr>{breakdown_rows}</table>
  {f'<h3>Manifest details</h3><ul>{detail_items}</ul>' if detail_items else ''}
  {f'<h3>Warnings</h3><ul>{warning_items}</ul>' if warning_items else ''}
</section>""")

    error_section = ""
    if errors:
        items = "".join(f"<li>{_esc(e.source)}: {_esc(e.error)}</li>" for e in errors)
        error_section = f'<section class="card"><h2>Errors</h2><ul>{items}</ul></section>'

    summary_rows = "".join(
        f"<tr><td class='sev-{_esc(r.level.lower())}'>{_esc(r.level)}</td>"
        f"<td>{_esc(r.score)}</td><td>{_esc(r.manifest.name)} v{_esc(r.manifest.version)}</td></tr>"
        for r in sorted(results, key=lambda x: -x.score)
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DARK-EXT-AUDITOR report</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ background:#0b0f14; color:#d6deeb; font-family:system-ui,Segoe UI,Roboto,sans-serif;
         margin:0; padding:16px; line-height:1.5; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  .card {{ background:#111927; border:1px solid #22314a; border-radius:12px;
           padding:18px; margin:16px 0; overflow-x:auto; }}
  h1 {{ color:#00e676; font-size:1.5rem; }} h2 {{ color:#40c4ff; }} h3 {{ color:#b0bec5; }}
  .muted {{ color:#90a4ae; }} code {{ color:#ffcc80; word-break:break-all; }}
  table {{ border-collapse:collapse; width:100%; font-size:.92rem; }}
  th,td {{ border:1px solid #22314a; padding:6px 8px; text-align:left; vertical-align:top; }}
  th {{ background:#16233a; }}
  .score {{ font-size:1.6rem; font-weight:700; }}
  .bar {{ background:#1c2a44; height:14px; border-radius:7px; overflow:hidden; margin:8px 0 16px; }}
  .fill {{ height:100%; }} .fill-low{{background:#00c853}} .fill-medium{{background:#ffd600}}
  .fill-high{{background:#ff6d00}} .fill-critical{{background:#ff1744}}
  .sev-low{{color:#00e676}} .sev-medium{{color:#ffd600}}
  .sev-high{{color:#ff9100}} .sev-critical{{color:#ff1744}}
  footer {{ color:#78909c; font-size:.85rem; margin:24px 0; }}
</style>
</head>
<body><div class="wrap">
<h1>DARK-EXT-AUDITOR v{_esc(__version__)}</h1>
<p>Browser Extension Permission Auditor by DARK IBRAHIM — Bug Bounty Hunter
&amp; Cyber Security Expert. Static analysis only: extension code was never
run, installed or modified. Indicators are not proof of malice.</p>
<section class="card"><h2>Summary</h2>
<table><tr><th>Level</th><th>Score</th><th>Extension</th></tr>{summary_rows}</table></section>
{''.join(sections)}
{error_section}
<footer>Generated offline by DARK-EXT-AUDITOR. Educational / defensive use only.
DARK IBRAHIM is not responsible for misuse.</footer>
</div></body></html>
"""
