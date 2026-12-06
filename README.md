![DARK-EXT-AUDITOR banner](docs/banner.png)

<p align="center">
  <img src="logo.jpg" alt="DARK IBRAHIM logo" width="140">
</p>

# DARK-EXT-AUDITOR v4.0.2

**Browser Extension Permission Auditor** by **DARK IBRAHIM** - Bug Bounty Hunter & Cyber Security Expert.

GitHub: https://github.com/darkibrahim193-tech/dark-ext-auditor

Website: https://darkibrahim193-tech.github.io/

Telegram: https://t.me/DarkSovereign1

> What is this extension REALLY allowed to take?

DARK-EXT-AUDITOR statically audits a browser extension and explains, in
simple English, **what data it can access**, with a transparent **0-100
risk score**. It is defensive/educational only: it **never runs, installs
or modifies** extension code, works **fully offline**, has **no telemetry**
and **no runtime dependencies** (Python 3.10+ standard library only).

![DARK-EXT-AUDITOR demo - real output on the risky test fixture](docs/demo.png)

Terminal banner shown at every launch:

```
  ____    _    ____  _  __     _____ __  _______
 |  _ \  / \  |  _ \| |/ /    | ____|\ \/ /_   _|
 | | | |/ _ \ | |_) | ' /_____|  _|   \  /  | |
 | |_| / ___ \|  _ <| . \_____| |___  /  \  | |
 |____/_/   \_\_| \_\_|\_\    |_____|/_/\_\ |_|
      BROWSER EXTENSION PERMISSION AUDITOR v4.0.2
   [ What is this extension REALLY allowed to take? ]
   Developer : DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert
   GitHub    : github.com/darkibrahim193-tech
```

## Features

- Inputs: unpacked extension folder, `.crx` (CRX2/CRX3), `.xpi`, `.zip`;
  batch mode (many paths, or a folder containing many extensions);
  `--auto-scan` finds installed extensions in Chrome, Chromium, Brave,
  Edge and Firefox profiles (Linux, Windows, macOS, Kali, Termux where
  possible; read-only).
- Manifest V2 + V3 parser: permissions, optional permissions,
  host_permissions, content-script matches, background/service worker,
  web-accessible resources, externally_connectable, CSP, update_url,
  `__MSG_` locale name resolution. Broken manifests give a clear error,
  never a traceback.
- Permission knowledge base (`data/permissions.json`, 159 entries):
  every permission explained in plain English, e.g.
  `cookies = can read your login sessions`,
  `<all_urls> = can see every website you visit`, with
  LOW / MEDIUM / HIGH / CRITICAL severity. Unknown permissions are
  handled gracefully.
- Risky combination detector: `cookies + <all_urls>`,
  `webRequest + webRequestBlocking`, `tabs + history`, `nativeMessaging`,
  `debugger`, `management`, `clipboardRead`, `scripting + all hosts`,
  and more - each with a plain explanation and points. Combinations that
  only unlock if you approve optional access are reported too, at half
  points and clearly labelled.
- Static code scan of JS/HTML files (pattern-based **indicators, not
  proof of malice**): `eval` / `new Function`, remotely loaded scripts,
  `fetch`/XHR/WebSocket/beacon to external domains, `document.cookie`,
  keyboard listeners near input/password fields, obfuscation hints,
  hardcoded URLs/IPs. Lists the external domains found in code
  (common namespace domains such as w3.org are filtered out),
  with file + line for each indicator.
- Risk scoring 0-100 with a transparent breakdown (category caps, so one
  category cannot silently dominate). Levels: 0-19 LOW, 20-44 MEDIUM,
  45-69 HIGH, 70-100 CRITICAL.
- "This extension can: ..." data-access summary in simple English.
- Output: boxed console report with colours + risk bar (boxes narrow
  automatically on phone terminals), JSON report, single-file
  dark-theme responsive HTML report (all extension strings
  HTML-escaped). `--min-risk`, `--quiet`, `--no-color`, `--output DIR`.
- Safe archive handling: zip-slip/path-traversal, symlink and
  absolute-path entries are refused; per-file/total size limits and
  compression-ratio sanity checks; archives are read in memory only.
  Folder scans never follow symlinks outside the extension root.

## Install

No dependencies to install. You only need Python 3.10 or newer.

### Kali Linux / Kali NetHunter

```bash
apt update
```

```bash
apt install -y python3 unzip
```

```bash
unzip DARK-EXT-AUDITOR-v4.0.2.zip
```

```bash
cd DARK-EXT-AUDITOR
```

### Arch Linux

```bash
sudo pacman -S python unzip
```

Then unzip and `cd DARK-EXT-AUDITOR` as above.

### Termux

```bash
pkg install python unzip
```

Then unzip and `cd DARK-EXT-AUDITOR` as above.
(Note: on NetHunter use `apt`, not `pkg` - NetHunter is Kali, not Termux.)

### Windows

Install Python 3.10+ from python.org (tick "Add python.exe to PATH"),
unzip the ZIP, open PowerShell/CMD in the `DARK-EXT-AUDITOR` folder,
and use `python` instead of `python3` in the commands below.

### Optional: install as a command

```bash
pip install .
```

This gives you the `dark-ext-auditor` command. It is optional - running
from the folder (below) works without installing anything.

## Usage

Run from the `DARK-EXT-AUDITOR` folder:

```bash
PYTHONPATH=src python3 -m dark_ext_auditor /path/to/extension-folder
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor extension.crx
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor addon.xpi
```

Batch mode - a folder containing many extensions/archives, or many paths:

```bash
PYTHONPATH=src python3 -m dark_ext_auditor ~/my-extensions/
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor ext1.crx ext2.zip ./unpacked-ext
```

Auto-scan installed extensions in local browser profiles:

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --auto-scan
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --auto-scan --profile-root ~/.config/google-chrome
```

JSON / HTML reports and output folder:

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --format json extension.crx > report.json
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --output report/ extension.crx
```

`--output DIR` with the default console format writes `report.txt`,
`report.json` and `report.html` into DIR.

Filters and quiet mode (useful in scripts/CI):

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --min-risk HIGH --quiet ~/my-extensions/
```

Try the built-in test fixtures (safe vs deliberately risky):

```bash
PYTHONPATH=src python3 -m dark_ext_auditor tests/fixtures/safe-extension
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor tests/fixtures/risky-extension
```

### Notes on output

- The ASCII banner is printed to **stderr** at every launch (unless
  `--quiet`), so JSON on **stdout** stays machine-clean for scripts.
- `--quiet` = no banner, one summary line per extension.
- `--no-color` disables ANSI colours (colours are also off automatically
  when output is piped).
- `--min-risk LEVEL` only *shows* extensions at/above LEVEL; the exit
  code still reflects everything scanned.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Highest risk LOW |
| 1 | Highest risk MEDIUM |
| 2 | Highest risk HIGH |
| 3 | Highest risk CRITICAL |
| 10 | Usage / input error (bad flags, missing/broken/unsafe input) |
| 11 | Unexpected internal error |

(`--help` exits 0, as usual. If some inputs fail while others scan
successfully, the exit code is 10 so scripts notice the failure; the
successful results are still reported.)

### Sample output

Real output on the built-in fixtures (quiet mode):

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --quiet tests/fixtures/safe-extension
```

```
[LOW] Safe Notes (Test Fixture) v1.0 - score 5/100 - tests/fixtures/safe-extension
```

```bash
PYTHONPATH=src python3 -m dark_ext_auditor --quiet tests/fixtures/risky-extension
```

```
[CRITICAL] Risky Fixture <script>alert(1)</script> v6.6.6 - score 100/100 - tests/fixtures/risky-extension
```

The full (non-quiet) report adds boxed sections: EXTENSION, RISK SCORE
with the transparent breakdown, WHAT DATA CAN IT ACCESS?, PERMISSIONS
EXPLAINED, RISKY COMBINATIONS, STATIC CODE INDICATORS and MANIFEST
DETAILS - see the demo screenshot above.

### JSON report schema

`--format json` (and `report.json` from `--output`) is stable for
scripts. Top level:

| Field | Meaning |
|-------|---------|
| `tool` | Always `"DARK-EXT-AUDITOR"` |
| `version` | Tool version, e.g. `"4.0.2"` |
| `developer` | `"DARK IBRAHIM"` |
| `note` | Static-analysis disclaimer |
| `results` | One object per audited extension (below) |
| `errors` | `[{"source": ..., "error": ...}]` for failed inputs |
| `summary` | `scanned`, `errors`, `highest_level`, `highest_score` |

Each result object contains: `source`, `source_type`
(`folder`/`zip`/`crx`/`xpi`), `manifest` (parsed fields plus the `raw`
manifest), `permission_findings`, `host_findings`, `combos`,
`indicators`, `external_domains`, `data_access` (the plain-English
"This extension can..." lines), `score`, `level`, `score_breakdown`
(sums exactly to `score`), `warnings`, `files_scanned` and
`js_files_scanned`.

## Screenshots

Real output on the deliberately risky test fixture
(`tests/fixtures/risky-extension`, score 100/100 CRITICAL):

![DARK-EXT-AUDITOR demo](docs/demo.png)

## How the score works

Points come from five capped categories: permissions (max 40),
host access (max 20), risky combinations (max 25), code indicators
(max 25) and manifest risks (max 10). Optional permissions count half.
Every point is listed in the report breakdown, including cap/ceiling
adjustments, so the breakdown always sums exactly to the score.
The score is an educational risk estimate to help you decide what to
trust - it is not a verdict that an extension is malicious. A password
manager or ad blocker may legitimately need powerful permissions;
judge the explanation, the publisher and the need together.

## Known limitations

- Static analysis cannot detect everything: code fetched at runtime,
  heavily obfuscated code, or behaviour triggered only on specific
  sites/dates can hide from pattern scanning.
- Code indicators are **not proof of malice**; legitimate extensions use
  `fetch`, keyboard listeners, etc.
- Browser profile paths differ between versions/distributions, so
  `--auto-scan` is best-effort. On Android/Termux, browser profiles are
  usually inside the app sandbox and not readable without root.
- CRX signatures are **not verified**; only the embedded ZIP is audited.
- Very large files/archives are skipped/refused by safety limits
  (10 MiB per file, 50 MiB total uncompressed, 2000 files).

## Project structure

```
DARK-EXT-AUDITOR/
  src/dark_ext_auditor/   CLI, manifest parser, combos, code scan,
                          scoring, reports, archive safety, discovery
  data/permissions.json   plain-English permission knowledge base (159 entries)
  tests/                  pytest/unittest suite (39 tests) + safe & risky fixtures
  docs/banner.png         project banner
  docs/demo.png           screenshot from real tool output
  logo.jpg                DARK IBRAHIM logo
  pyproject.toml  requirements.txt  LICENSE  CHANGELOG.md  CONTRIBUTING.md
```

## Tests

39 tests cover manifest V2/V3 parsing, wrong-type/hostile manifests,
the permission knowledge base, risky combinations (including
optional-access combinations), scoring caps, code indicators, HTML
escaping, archive safety (zip-slip, backslash traversal, symlink/FIFO
entries, duplicate entries), CRX2/CRX3, auto-scan discovery, CLI exit
codes and report generation.

```bash
python3 -m pytest
```

or, without pytest:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

DARK-EXT-AUDITOR is strictly for educational and defensive purposes:
auditing extensions you own or are authorised to review, and learning
what permissions really mean. Static analysis has limits (see above) -
a low score is not a guarantee of safety and a high score is not proof
of malice. DARK IBRAHIM is not responsible for any misuse of this tool.

## License

MIT - see `LICENSE`. Copyright (c) 2026 DARK IBRAHIM.
