"""Risky permission-combination detector.

A single permission may be fine; combinations are what let an extension
steal sessions, spy on browsing, or take over the browser. Each combo
has a plain-English explanation and transparent points.
"""

from __future__ import annotations

from .models import ComboFinding
from .permissions import is_all_hosts


def detect_combos(permissions: set[str], host_patterns: list[str],
                  content_matches: list[str],
                  optional_permissions: set[str] | None = None,
                  optional_host_patterns: list[str] | None = None,
                  ) -> list[ComboFinding]:
    """Detect risky combinations.

    Combinations that only become possible if the user approves an
    optional permission/host are reported too, at half points and
    clearly labelled, so optional access is never understated.
    """
    required = _detect(permissions, host_patterns, content_matches)
    if not optional_permissions and not optional_host_patterns:
        return required
    combined = _detect(
        set(permissions) | set(optional_permissions or set()),
        list(host_patterns) + list(optional_host_patterns or []),
        content_matches)
    known = {c.name for c in required}
    for combo in combined:
        if combo.name not in known:
            required.append(ComboFinding(
                combo.name + " (if optional access is approved)",
                combo.severity, max(1, round(combo.points / 2)),
                "Only if you approve the optional access: "
                + combo.explanation[0].lower() + combo.explanation[1:]))
    return required


def _detect(permissions: set[str], host_patterns: list[str],
            content_matches: list[str]) -> list[ComboFinding]:
    perms = set(permissions)
    all_hosts = any(is_all_hosts(p) for p in host_patterns + content_matches)
    broad_hosts = all_hosts or any("://*/*" in p for p in host_patterns)
    combos: list[ComboFinding] = []

    def add(name: str, severity: str, points: int, explanation: str) -> None:
        combos.append(ComboFinding(name, severity, points, explanation))

    if "cookies" in perms and all_hosts:
        add("cookies + <all_urls>", "CRITICAL", 15,
            "Can read login-session cookies for EVERY site: full account "
            "hijacking power if the extension turns malicious.")
    elif "cookies" in perms and broad_hosts:
        add("cookies + broad host access", "HIGH", 10,
            "Can read login-session cookies across many sites.")
    if {"webRequest", "webRequestBlocking"} <= perms:
        add("webRequest + webRequestBlocking", "CRITICAL", 14,
            "Can watch, block and rewrite your network traffic (URLs and headers).")
    if "webRequest" in perms and all_hosts:
        add("webRequest + <all_urls>", "HIGH", 10,
            "Can observe network requests on every site you visit.")
    if {"tabs", "history"} <= perms:
        add("tabs + history", "HIGH", 10,
            "Sees both your open tabs and your full browsing history: a "
            "complete picture of your browsing life.")
    if "nativeMessaging" in perms:
        add("nativeMessaging", "CRITICAL", 12,
            "Can talk to native programs on your computer, escaping the "
            "browser sandbox. Only trust this for well-known tools.")
    if "debugger" in perms:
        add("debugger", "CRITICAL", 12,
            "Can attach to tabs like DevTools: read page content, run code "
            "in pages and inspect network traffic.")
    if "management" in perms:
        add("management", "HIGH", 10,
            "Can disable or uninstall your other extensions, including "
            "security tools.")
    if "clipboardRead" in perms:
        add("clipboardRead", "HIGH", 8,
            "Can read everything you copy: passwords, OTP codes, private text.")
    if {"clipboardRead", "clipboardWrite"} <= perms:
        add("clipboardRead + clipboardWrite", "HIGH", 6,
            "Can both read and silently replace your clipboard (for example "
            "swap a copied wallet address or command).")
    if "scripting" in perms and all_hosts:
        add("scripting + all hosts", "CRITICAL", 14,
            "Can inject its own JavaScript into every website you visit.")
    elif "scripting" in perms and broad_hosts:
        add("scripting + broad hosts", "HIGH", 9,
            "Can inject its own JavaScript into many websites.")
    if "downloads" in perms and all_hosts:
        add("downloads + all hosts", "HIGH", 9,
            "Can silently download files while watching every site.")
    if "proxy" in perms:
        add("proxy", "HIGH", 10,
            "Can route all your browser traffic through a server it controls.")
    if "privacy" in perms:
        add("privacy", "HIGH", 8,
            "Can weaken browser privacy protections (tracking, WebRTC, etc.).")
    if "desktopCapture" in perms:
        add("desktopCapture", "CRITICAL", 12,
            "Can record your whole screen, not just the browser.")
    if "pageCapture" in perms:
        add("pageCapture", "HIGH", 8,
            "Can save complete copies of pages you view, including private content.")
    if "declarativeNetRequestWithHostAccess" in perms and all_hosts:
        add("declarativeNetRequestWithHostAccess + all hosts", "HIGH", 10,
            "Can block/redirect requests everywhere and see request details.")
    if {"history", "cookies"} <= perms:
        add("history + cookies", "HIGH", 9,
            "Knows where you go and holds your login sessions there.")
    if {"tabs", "cookies"} <= perms and all_hosts:
        add("tabs + cookies + <all_urls>", "CRITICAL", 10,
            "Watches your tabs and can steal sessions from every site.")
    if "browsingData" in perms and "history" in perms:
        add("browsingData + history", "MEDIUM", 6,
            "Can read your history and wipe browsing traces afterwards.")
    if "identity" in perms and all_hosts:
        add("identity + all hosts", "HIGH", 8,
            "Can get sign-in tokens while accessing every site.")
    if "userScripts" in perms and all_hosts:
        add("userScripts + all hosts", "HIGH", 10,
            "Can run arbitrary user scripts on every site.")
    return combos
