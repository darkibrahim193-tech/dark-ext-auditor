# Changelog

## 4.0.2
- First release of DARK-EXT-AUDITOR by DARK IBRAHIM.
- Manifest V2 + V3 parser (permissions, host permissions, content scripts,
  background/service worker, web-accessible resources, externally
  connectable, CSP, update URL, __MSG_ locale name resolution).
- Plain-English permission knowledge base (`data/permissions.json`).
- Risky combination detector and transparent 0-100 risk scoring with caps.
- Static JS/HTML indicator scan with external-domain listing.
- Folder, .crx (CRX2/CRX3), .xpi and .zip inputs; batch mode; --auto-scan
  discovery for Chrome/Chromium/Brave/Edge/Firefox profiles.
- Boxed console report, JSON report, single-file dark HTML report.
- Safe archive handling: zip-slip, symlink, absolute-path, size and
  compression-ratio checks; in-memory only, code never executed.
- QA audit + professional polish (same version 4.0.2): hostile-manifest
  type handling with warnings, optional-access combinations at half
  points, no double-counting of optional duplicates, duplicate/FIFO
  archive entries refused, __MACOSX wrapper handling, banner on
  --help/--version, narrow phone-terminal report width, project banner
  and logo, expanded README with sample output and JSON schema.
  Test suite grown to 39 tests.
