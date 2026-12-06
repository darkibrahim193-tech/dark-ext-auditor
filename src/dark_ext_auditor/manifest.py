"""Manifest V2 / V3 parser with robust, traceback-free error handling."""

from __future__ import annotations

import json
import re
from typing import Any

from .errors import AuditInputError
from .models import ManifestInfo
from .permissions import is_host_pattern

_MSG_RE = re.compile(r"^__MSG_([A-Za-z0-9_@]+)__$")


def _string_list(value: Any, field_name: str = "",
                 warnings: list[str] | None = None) -> list[str]:
    """Return a list of strings from a manifest field, never crashing.

    Hostile/malformed manifests may use wrong types (a bare string, a
    dict, numbers, nulls). A bare string is treated as a single entry
    so access is never silently understated; other wrong types are
    ignored with a warning that is shown in the report.
    """
    if value is None:
        return []
    if isinstance(value, str):
        if warnings is not None and field_name:
            warnings.append(
                f"Manifest field '{field_name}' should be a list; "
                "treated the single string as one entry.")
        return [value]
    if isinstance(value, list):
        result = [v for v in value if isinstance(v, str)]
        if warnings is not None and field_name and len(result) != len(value):
            warnings.append(
                f"Manifest field '{field_name}' contained "
                f"{len(value) - len(result)} non-string entr"
                f"{'y' if len(value) - len(result) == 1 else 'ies'}; ignored.")
        return result
    if warnings is not None and field_name:
        warnings.append(
            f"Manifest field '{field_name}' has the wrong type "
            f"({type(value).__name__}); ignored.")
    return []


def _text_field(value: Any, default: str, field_name: str,
                warnings: list[str]) -> str:
    """Coerce a manifest text field safely (null/dict/list -> default)."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if value is not None:
        warnings.append(
            f"Manifest field '{field_name}' has the wrong type "
            f"({type(value).__name__}); using '{default}' instead.")
    return default


def _resolve_message(value: str, files: dict[str, bytes], default_locale: str) -> str:
    """Resolve __MSG_name__ from _locales/<locale>/messages.json if possible."""
    match = _MSG_RE.match(value.strip())
    if not match:
        return value
    key = match.group(1)
    locales = [default_locale, "en", "en_US", "en_GB"]
    seen: set[str] = set()
    for locale in locales:
        if not locale or locale in seen:
            continue
        seen.add(locale)
        raw = files.get(f"_locales/{locale}/messages.json")
        if raw is None:
            continue
        try:
            messages = json.loads(raw.decode("utf-8-sig", errors="replace"))
        except ValueError:
            continue
        entry = messages.get(key) if isinstance(messages, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get("message"), str):
            return entry["message"]
    return value  # show the raw placeholder rather than guessing


def parse_manifest(files: dict[str, bytes], source_label: str) -> ManifestInfo:
    raw_bytes = files.get("manifest.json")
    if raw_bytes is None:
        raise AuditInputError(f"{source_label}: manifest.json not found.")
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AuditInputError(f"{source_label}: manifest.json is not valid UTF-8 ({exc}).") from exc
    # Some manifests contain // comments (JSONC). Strip full-line comments
    # only as a fallback if strict JSON parsing fails.
    try:
        data = json.loads(text)
    except ValueError:
        stripped = "\n".join(
            line for line in text.splitlines() if not line.strip().startswith("//")
        )
        try:
            data = json.loads(stripped)
        except ValueError as exc:
            raise AuditInputError(
                f"{source_label}: manifest.json is broken / not valid JSON ({exc}). "
                "The extension may be corrupted or not a real extension."
            ) from exc
    if not isinstance(data, dict):
        raise AuditInputError(f"{source_label}: manifest.json must contain a JSON object.")

    info = ManifestInfo(raw=data)
    warnings = info.warnings
    info.default_locale = _text_field(data.get("default_locale"), "",
                                      "default_locale", warnings)
    info.name = _resolve_message(
        _text_field(data.get("name"), "Unknown extension", "name", warnings),
        files, info.default_locale)
    info.version = _text_field(data.get("version"), "unknown",
                               "version", warnings)
    info.description = _resolve_message(
        _text_field(data.get("description"), "", "description", warnings),
        files, info.default_locale)
    mv = data.get("manifest_version")
    # bool is a subclass of int: manifest_version=true is not version 1.
    info.manifest_version = mv if isinstance(mv, int) and not isinstance(mv, bool) else None
    if mv is not None and info.manifest_version is None:
        warnings.append("Manifest field 'manifest_version' is not a number; "
                        "manifest version shown as unknown.")
    info.update_url = _text_field(data.get("update_url"), "",
                                  "update_url", warnings)
    csp = data.get("content_security_policy")
    if csp is not None and not isinstance(csp, (str, dict)):
        warnings.append("Manifest field 'content_security_policy' has the "
                        f"wrong type ({type(csp).__name__}); ignored.")
        csp = None
    info.content_security_policy = csp

    # Permissions: in MV2 host patterns live inside "permissions";
    # in MV3 they live in "host_permissions". Separate them either way.
    for entry in _string_list(data.get("permissions"), "permissions", warnings):
        if is_host_pattern(entry):
            info.host_permissions.append(entry)
        else:
            info.permissions.append(entry)
    for entry in _string_list(data.get("optional_permissions"), "optional_permissions", warnings):
        if is_host_pattern(entry):
            info.optional_host_permissions.append(entry)
        else:
            info.optional_permissions.append(entry)
    info.host_permissions.extend(_string_list(data.get("host_permissions"), "host_permissions", warnings))
    info.optional_host_permissions.extend(_string_list(data.get("optional_host_permissions"), "optional_host_permissions", warnings))

    # Content scripts
    content_scripts = data.get("content_scripts")
    if content_scripts is not None and not isinstance(content_scripts, list):
        warnings.append("Manifest field 'content_scripts' has the wrong "
                        f"type ({type(content_scripts).__name__}); ignored.")
    if isinstance(content_scripts, list):
        for cs in content_scripts:
            if isinstance(cs, dict):
                info.content_scripts.append(cs)
                info.content_script_matches.extend(_string_list(cs.get("matches"), "content_scripts.matches", warnings))

    background = data.get("background")
    if isinstance(background, dict):
        info.background = background
    elif background is not None:
        warnings.append("Manifest field 'background' has the wrong type "
                        f"({type(background).__name__}); ignored.")

    # web_accessible_resources: MV2 = list of strings,
    # MV3 = list of {"resources": [...], "matches": [...]}
    war = data.get("web_accessible_resources")
    if war is not None and not isinstance(war, list):
        warnings.append("Manifest field 'web_accessible_resources' has the "
                        f"wrong type ({type(war).__name__}); ignored.")
    if isinstance(war, list):
        for entry in war:
            if isinstance(entry, str):
                info.web_accessible_resources.append(entry)
            elif isinstance(entry, dict):
                for res in _string_list(entry.get("resources"), "web_accessible_resources.resources", warnings):
                    matches = ", ".join(_string_list(entry.get("matches"), "web_accessible_resources.matches", warnings)) or "?"
                    info.web_accessible_resources.append(f"{res} (matches: {matches})")

    externally = data.get("externally_connectable")
    if isinstance(externally, dict):
        info.externally_connectable = externally
    elif externally is not None:
        warnings.append("Manifest field 'externally_connectable' has the "
                        f"wrong type ({type(externally).__name__}); ignored.")

    # De-duplicate while keeping order.
    for attr in ("permissions", "optional_permissions", "host_permissions",
                 "optional_host_permissions", "content_script_matches"):
        seen: set[str] = set()
        unique = []
        for item in getattr(info, attr):
            if item not in seen:
                seen.add(item)
                unique.append(item)
        setattr(info, attr, unique)
    return info
