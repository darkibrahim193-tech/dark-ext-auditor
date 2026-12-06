# Contributing to DARK-EXT-AUDITOR

Developer: DARK IBRAHIM - Bug Bounty Hunter & Cyber Security Expert.

Rules:
- Defensive / educational only. Never add features that run, install or
  modify extension code, and never add network calls or telemetry.
- Standard library only at runtime. No new dependencies without discussion.
- English only inside the tool, README and reports.
- Add/extend tests for every change: `python -m pytest` (or
  `python -m unittest discover -s tests`).
- If you edit `data/permissions.json`, copy the same file to
  `src/dark_ext_auditor/data/permissions.json` (a test checks they match).
- Keep explanations in simple, plain English for non-programmers.
