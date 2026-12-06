"""Auto-scan discovery of installed extensions in browser profiles.

Read-only: profile folders are only listed/read, never modified.
Profile paths differ between versions/distributions, so discovery is
best-effort and missing browsers are simply skipped.
"""

from __future__ import annotations

import os
import platform
from pathlib import Path


def candidate_profile_roots(home: Path | None = None,
                            system: str | None = None,
                            environ: dict[str, str] | None = None) -> list[tuple[str, Path]]:
    home = home or Path.home()
    system = (system or platform.system()).lower()
    env = environ if environ is not None else dict(os.environ)
    roots: list[tuple[str, Path]] = []

    if system == "windows":
        local = Path(env.get("LOCALAPPDATA", str(home / "AppData/Local")))
        roaming = Path(env.get("APPDATA", str(home / "AppData/Roaming")))
        roots += [
            ("Chrome", local / "Google/Chrome/User Data"),
            ("Chromium", local / "Chromium/User Data"),
            ("Brave", local / "BraveSoftware/Brave-Browser/User Data"),
            ("Edge", local / "Microsoft/Edge/User Data"),
            ("Firefox", roaming / "Mozilla/Firefox/Profiles"),
        ]
    elif system == "darwin":
        support = home / "Library/Application Support"
        roots += [
            ("Chrome", support / "Google/Chrome"),
            ("Chromium", support / "Chromium"),
            ("Brave", support / "BraveSoftware/Brave-Browser"),
            ("Edge", support / "Microsoft Edge"),
            ("Firefox", support / "Firefox/Profiles"),
        ]
    else:  # Linux, Kali, Termux and other Unix-like systems
        config = home / ".config"
        roots += [
            ("Chrome", config / "google-chrome"),
            ("Chromium", config / "chromium"),
            ("Brave", config / "BraveSoftware/Brave-Browser"),
            ("Edge", config / "microsoft-edge"),
            ("Firefox", home / ".mozilla/firefox"),
            # Snap / Flatpak layouts
            ("Chromium (snap)", home / "snap/chromium/common/chromium"),
            ("Firefox (snap)", home / "snap/firefox/common/.mozilla/firefox"),
            ("Chrome (flatpak)", home / ".var/app/com.google.Chrome/config/google-chrome"),
            ("Firefox (flatpak)", home / ".var/app/org.mozilla.firefox/.mozilla/firefox"),
        ]
        # Termux: browsers usually live in the Android app sandbox, which
        # is not readable without root. Check the shared-storage guesses
        # anyway; they will simply not exist on most devices.
        if "com.termux" in str(home) or env.get("TERMUX_VERSION"):
            roots += [
                ("Firefox (Termux guess)", home / ".mozilla/firefox"),
                ("Chromium (Termux guess)", home / ".config/chromium"),
            ]
    return roots


def _discover_in_root(browser: str, root: Path) -> list[Path]:
    found: list[Path] = []
    if not root.is_dir():
        return found
    # Chrome-family: <profile>/Extensions/<id>/<version>/manifest.json
    # The root may be "User Data" (profiles are subfolders) or one profile.
    profile_dirs = [root]
    try:
        profile_dirs += [p for p in root.iterdir() if p.is_dir()]
    except OSError:
        pass
    for profile in profile_dirs:
        extensions_dir = profile / "Extensions"
        if extensions_dir.is_dir():
            try:
                for ext_id_dir in sorted(extensions_dir.iterdir()):
                    if not ext_id_dir.is_dir():
                        continue
                    # An update can leave an old version folder behind;
                    # audit only the most recently modified version,
                    # which is the one the browser actually loads.
                    version_dirs = [
                        d for d in ext_id_dir.iterdir()
                        if d.is_dir() and (d / "manifest.json").is_file()
                    ]
                    if version_dirs:
                        def _mtime(d: Path) -> float:
                            try:
                                return d.stat().st_mtime
                            except OSError:
                                return 0.0
                        found.append(max(version_dirs, key=_mtime))
            except OSError:
                continue
    # Firefox: <profile>/extensions/*.xpi  (root may be Profiles/ or one profile)
    firefox_dirs = [root]
    try:
        firefox_dirs += [p for p in root.iterdir() if p.is_dir()]
    except OSError:
        pass
    for profile in firefox_dirs:
        ext_dir = profile / "extensions"
        if ext_dir.is_dir():
            try:
                found += sorted(ext_dir.glob("*.xpi"))
            except OSError:
                continue
    return found


def discover_extensions(
    extra_roots: list[Path] | None = None,
    home: Path | None = None,
    system: str | None = None,
    environ: dict[str, str] | None = None,
) -> list[tuple[str, Path]]:
    """Return [(browser_label, extension_path), ...] for installed extensions."""
    results: list[tuple[str, Path]] = []
    seen: set[str] = set()
    if extra_roots:
        # Explicit roots (custom profile / tests): scan only those.
        candidates = [("Custom profile", Path(r)) for r in extra_roots]
    else:
        candidates = candidate_profile_roots(home, system, environ)
    for browser, root in candidates:
        for path in _discover_in_root(browser, root):
            key = str(path)
            if key not in seen:
                seen.add(key)
                results.append((browser, path))
    return results
