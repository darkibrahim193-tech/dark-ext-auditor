"""Orchestrates one audit: read -> parse -> analyse -> score."""

from __future__ import annotations

from pathlib import Path

from . import archive
from .codescan import scan_code
from .combos import detect_combos
from .errors import AuditInputError
from .manifest import parse_manifest
from .models import AuditResult
from .permissions import classify_host_pattern, describe_permission
from .scoring import compute_score

ARCHIVE_SUFFIXES = {".crx", ".xpi", ".zip"}


def _data_access_summary(result: AuditResult) -> list[str]:
    lines: list[str] = []
    seen: set[str] = set()

    def add(text: str) -> None:
        sentence = text[0].upper() + text[1:] if text else text
        if sentence.lower() not in seen:
            seen.add(sentence.lower())
            lines.append(sentence)

    for finding in result.permission_findings:
        prefix = "(If you approve it) it can " if finding.optional else "It can "
        add(prefix + finding.can + ".")
    for host in result.host_findings:
        # Avoid repeating the same broad-host sentence many times.
        add(("It can " + host.can + ".") if not host.optional
            else "(If you approve it) it can " + host.can + ".")
    for combo in result.combos:
        add(combo.explanation)
    if result.external_domains:
        add("Its code mentions these external domains: "
            + ", ".join(result.external_domains[:15])
            + (" ..." if len(result.external_domains) > 15 else "") + ".")
    if not lines:
        lines.append("It requests no special permissions. It can only do "
                     "what a normal web page can do.")
    return lines


def audit_files(files: dict[str, bytes], source: str, source_type: str,
                warnings: list[str] | None = None) -> AuditResult:
    manifest_path, rebased = archive.locate_manifest(files)
    manifest = parse_manifest(rebased, source)

    permission_findings = [describe_permission(p) for p in manifest.permissions]
    # An optional permission that is already required adds nothing;
    # counting it again would double-count the same access.
    required_perms = set(manifest.permissions)
    permission_findings += [describe_permission(p, optional=True)
                            for p in manifest.optional_permissions
                            if p not in required_perms]

    host_findings = [classify_host_pattern(p, source="host_permissions")
                     for p in manifest.host_permissions]
    required_hosts = {h.lower() for h in manifest.host_permissions}
    host_findings += [classify_host_pattern(p, optional=True, source="optional_host_permissions")
                      for p in manifest.optional_host_permissions
                      if p.lower() not in required_hosts]
    # Content-script matches are real site access too. Add patterns not
    # already covered by host_permissions so access is never understated.
    known_hosts = {h.pattern.lower() for h in host_findings}
    for match in manifest.content_script_matches:
        if match.lower() not in known_hosts:
            host_findings.append(classify_host_pattern(match, source="content_scripts"))
            known_hosts.add(match.lower())

    combos = detect_combos(
        set(manifest.permissions),
        manifest.host_permissions,
        manifest.content_script_matches,
        optional_permissions=set(manifest.optional_permissions),
        optional_host_patterns=manifest.optional_host_permissions,
    )
    indicators, domains, js_scanned, code_warnings = scan_code(rebased)
    score, level, breakdown = compute_score(
        permission_findings, host_findings, combos, indicators, manifest)

    result = AuditResult(
        source=source, source_type=source_type, manifest=manifest,
        permission_findings=permission_findings, host_findings=host_findings,
        combos=combos, indicators=indicators, external_domains=domains,
        score=score, level=level, score_breakdown=breakdown,
        warnings=list(warnings or []) + manifest.warnings + code_warnings,
        files_scanned=len(rebased), js_files_scanned=js_scanned,
    )
    result.data_access = _data_access_summary(result)
    return result


def audit_path(path: Path) -> AuditResult:
    if not path.exists():
        raise AuditInputError(f"Path does not exist: {path}")
    if path.is_dir():
        files, warnings = archive.read_folder(path)
        return audit_files(files, str(path), "folder", warnings)
    if path.is_file() and path.suffix.lower() in ARCHIVE_SUFFIXES:
        files, source_type = archive.read_archive_file(path)
        return audit_files(files, str(path), source_type)
    raise AuditInputError(
        f"{path}: unsupported input. Give an unpacked extension folder "
        "or a .crx / .xpi / .zip file."
    )


def expand_batch_container(path: Path) -> list[Path]:
    """A directory without manifest.json: its children are the extensions."""
    children: list[Path] = []
    try:
        entries = sorted(path.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        raise AuditInputError(f"Cannot list {path}: {exc}") from exc
    for entry in entries:
        if entry.is_symlink():
            continue
        if entry.is_dir() and (entry / "manifest.json").is_file():
            children.append(entry)
        elif entry.is_file() and entry.suffix.lower() in ARCHIVE_SUFFIXES:
            children.append(entry)
        elif entry.is_dir():
            # One more level: container/browser/profile style layouts.
            try:
                for sub in sorted(entry.iterdir(), key=lambda p: p.name.lower()):
                    if sub.is_dir() and (sub / "manifest.json").is_file():
                        children.append(sub)
                    elif sub.is_file() and sub.suffix.lower() in ARCHIVE_SUFFIXES:
                        children.append(sub)
            except OSError:
                continue
    return children


def is_single_extension_dir(path: Path) -> bool:
    return path.is_dir() and (path / "manifest.json").is_file()
