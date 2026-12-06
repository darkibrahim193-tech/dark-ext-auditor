"""Static, pattern-based scan of extension JavaScript/HTML.

IMPORTANT: these are INDICATORS, not proof of malice. Legitimate
extensions use fetch(), eval-free code can still be harmful, and
obfuscated code can hide from patterns. Code is only read as text;
it is never executed.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .models import CodeIndicator

MAX_JS_FILES = 500
MAX_JS_FILE_BYTES = 2 * 1024 * 1024
MAX_INDICATORS_PER_CATEGORY = 25
SNIPPET_LEN = 120

# category -> (severity, points per finding, explanation)
CATEGORY_INFO: dict[str, tuple[str, int, str]] = {
    "eval": ("HIGH", 4, "eval() runs code from a string; a classic way to hide behaviour."),
    "function-constructor": ("HIGH", 4, "new Function() builds code from a string, like eval()."),
    "remote-script": ("CRITICAL", 8, "Loads a script from a remote server; behaviour can change after install."),
    "import-scripts-remote": ("CRITICAL", 8, "importScripts() from a remote URL loads outside code into the extension."),
    "network-external": ("MEDIUM", 3, "Sends/receives data with an external domain (fetch/XHR/WebSocket/beacon)."),
    "document-cookie": ("HIGH", 5, "Reads document.cookie from page context (session material)."),
    "keyboard-listener": ("MEDIUM", 3, "Listens to keyboard events; can be used for keylogging."),
    "keyboard-near-input": ("HIGH", 6, "Keyboard listener near input/password fields: keylogging indicator."),
    "obfuscation": ("MEDIUM", 3, "Obfuscation hint (long encoded blob, atob, fromCharCode chains, packed code)."),
    "hardcoded-url": ("LOW", 1, "Hardcoded external URL in code."),
    "hardcoded-ip": ("MEDIUM", 3, "Hardcoded IP address in code; legitimate extensions rarely need raw IPs."),
}

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("eval", re.compile(r"\beval\s*\(")),
    ("function-constructor", re.compile(r"\bnew\s+Function\s*\(")),
    ("remote-script", re.compile(
        r"""(?:\.src\s*=\s*['"]https?://|<script[^>]+src\s*=\s*['"]?https?://)""", re.I)),
    ("import-scripts-remote", re.compile(r"""importScripts\s*\(\s*['"]https?://""")),
    ("document-cookie", re.compile(r"document\s*\.\s*cookie")),
    ("keyboard-listener", re.compile(
        r"""addEventListener\s*\(\s*['"](?:keydown|keypress|keyup)['"]"""
        r"""|\bon(?:keydown|keypress|keyup)\s*=""")),
]

_NETWORK_RE = re.compile(
    r"""(?:\bfetch\s*\(|XMLHttpRequest|new\s+WebSocket\s*\(|navigator\s*\.\s*sendBeacon\s*\(|\$\s*\.\s*ajax\s*\()"""
)
_URL_RE = re.compile(r"""(?:https?|wss?)://[^\s'"`<>\)\]]+""")
_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_B64_RE = re.compile(r"""['"][A-Za-z0-9+/=]{200,}['"]""")
_HEX_RE = re.compile(r"""(?:\\x[0-9a-fA-F]{2}){40,}""")
_FROMCHAR_RE = re.compile(r"String\s*\.\s*fromCharCode")
_ATOB_RE = re.compile(r"\batob\s*\(")
_PACKED_RE = re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k")
_INPUT_HINT_RE = re.compile(r"password|input|textarea|keylog|credential", re.I)

# Domains that appear in almost every bundle and are not data exfiltration.
_BENIGN_DOMAINS = {"www.w3.org", "w3.org", "schemas.openxmlformats.org",
                   "www.google.com", "developer.mozilla.org"}


def _snippet(line: str) -> str:
    text = " ".join(line.strip().split())
    return text[:SNIPPET_LEN] + ("..." if len(text) > SNIPPET_LEN else "")


def _domain_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def scan_code(files: dict[str, bytes]) -> tuple[list[CodeIndicator], list[str], int, list[str]]:
    """Return (indicators, external_domains, js_files_scanned, warnings)."""
    indicators: list[CodeIndicator] = []
    domains: set[str] = set()
    warnings: list[str] = []
    counts: dict[str, int] = {}
    js_files = 0

    def add(category: str, file: str, line_no: int, line: str) -> None:
        if counts.get(category, 0) >= MAX_INDICATORS_PER_CATEGORY:
            return
        counts[category] = counts.get(category, 0) + 1
        severity, _points, explanation = CATEGORY_INFO[category]
        indicators.append(CodeIndicator(category, severity, file, line_no,
                                        _snippet(line), explanation))

    candidates = sorted(
        p for p in files
        if p.lower().endswith((".js", ".mjs", ".cjs", ".html", ".htm"))
    )
    if len(candidates) > MAX_JS_FILES:
        warnings.append(
            f"Only the first {MAX_JS_FILES} of {len(candidates)} JS/HTML files were scanned."
        )
        candidates = candidates[:MAX_JS_FILES]

    for path in candidates:
        data = files[path]
        if len(data) > MAX_JS_FILE_BYTES:
            warnings.append(f"Skipped oversized code file ({len(data)} bytes): {path}")
            continue
        if b"\x00" in data[:4096]:
            continue  # binary, not code
        js_files += 1
        text = data.decode("utf-8", errors="replace")
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            for category, pattern in _PATTERNS:
                if pattern.search(line):
                    if category == "keyboard-listener":
                        window = "\n".join(lines[max(0, idx - 6): idx + 5])
                        if _INPUT_HINT_RE.search(window):
                            add("keyboard-near-input", path, idx, line)
                            continue
                    add(category, path, idx, line)
            if _NETWORK_RE.search(line):
                urls = _URL_RE.findall(line)
                external = [u for u in urls if _domain_of(u) not in _BENIGN_DOMAINS]
                if external or "http" in line:
                    add("network-external", path, idx, line)
                elif re.search(r"fetch\s*\(\s*['\"]https?://", line):
                    add("network-external", path, idx, line)
            if _B64_RE.search(line) or _HEX_RE.search(line) or _PACKED_RE.search(line):
                add("obfuscation", path, idx, line)
            elif _FROMCHAR_RE.search(line) and line.count("fromCharCode") >= 1 and len(line) > 120:
                add("obfuscation", path, idx, line)
            elif _ATOB_RE.search(line):
                add("obfuscation", path, idx, line)
            url_indicator_added = False
            for url in _URL_RE.findall(line):
                domain = _domain_of(url)
                if domain and domain not in _BENIGN_DOMAINS:
                    domains.add(domain)
                    if not url_indicator_added:
                        # One indicator per line; every domain is still
                        # collected in the external-domain list.
                        add("hardcoded-url", path, idx, line)
                        url_indicator_added = True
            for ip in _IP_RE.findall(line):
                if not ip.startswith(("127.", "0.", "255.")):
                    domains.add(ip)
                    add("hardcoded-ip", path, idx, line)
    return indicators, sorted(domains), js_files, warnings
