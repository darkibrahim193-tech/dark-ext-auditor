"""Tests for DARK-EXT-AUDITOR. Run with pytest or unittest."""

import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dark_ext_auditor import archive  # noqa: E402
from dark_ext_auditor.auditor import audit_files, audit_path  # noqa: E402
from dark_ext_auditor.cli import main  # noqa: E402
from dark_ext_auditor.combos import detect_combos  # noqa: E402
from dark_ext_auditor.discovery import discover_extensions  # noqa: E402
from dark_ext_auditor.errors import AuditInputError  # noqa: E402
from dark_ext_auditor.manifest import parse_manifest  # noqa: E402
from dark_ext_auditor.permissions import classify_host_pattern, describe_permission  # noqa: E402
from dark_ext_auditor.reports import render_html, render_json  # noqa: E402
from dark_ext_auditor.scoring import level_for_score  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
SAFE = FIXTURES / "safe-extension"
RISKY = FIXTURES / "risky-extension"


def make_zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


class ManifestTests(unittest.TestCase):
    def test_v3_parsing(self):
        result = audit_path(SAFE)
        self.assertEqual(result.manifest.manifest_version, 3)
        self.assertEqual(result.manifest.permissions, ["storage", "activeTab"])
        self.assertEqual(result.level, "LOW")
        self.assertLess(result.score, 20)

    def test_v2_host_in_permissions_and_locale_name(self):
        result = audit_path(RISKY)
        self.assertEqual(result.manifest.manifest_version, 2)
        self.assertIn("<all_urls>", result.manifest.host_permissions)
        self.assertNotIn("<all_urls>", result.manifest.permissions)
        self.assertIn("Risky Fixture", result.manifest.name)  # __MSG_ resolved
        self.assertEqual(result.level, "CRITICAL")
        self.assertGreaterEqual(result.score, 70)

    def test_v3_fields(self):
        files = {"manifest.json": json.dumps({
            "manifest_version": 3, "name": "X", "version": "1",
            "permissions": ["scripting"],
            "host_permissions": ["https://*.example.com/*"],
            "optional_host_permissions": ["<all_urls>"],
            "background": {"service_worker": "sw.js"},
            "web_accessible_resources": [
                {"resources": ["a.js"], "matches": ["<all_urls>"]}],
            "content_security_policy": {"extension_pages": "script-src 'self'"},
            "externally_connectable": {"ids": ["abc"]},
            "update_url": "https://example.com/upd.xml",
        }).encode()}
        info = parse_manifest(files, "test")
        self.assertEqual(info.background["service_worker"], "sw.js")
        self.assertIn("a.js", info.web_accessible_resources[0])
        self.assertEqual(info.optional_host_permissions, ["<all_urls>"])
        self.assertEqual(info.update_url, "https://example.com/upd.xml")

    def test_malformed_manifest_clean_error(self):
        with self.assertRaises(AuditInputError):
            audit_files({"manifest.json": b"{not json"}, "bad", "folder")

    def test_missing_manifest_clean_error(self):
        with self.assertRaises(AuditInputError):
            audit_files({"x.js": b"1"}, "bad", "folder")


class PermissionTests(unittest.TestCase):
    def test_known_permission(self):
        finding = describe_permission("cookies")
        self.assertTrue(finding.known)
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertIn("login", finding.explanation.lower())

    def test_unknown_permission_graceful(self):
        finding = describe_permission("someFuturePermissionXYZ")
        self.assertFalse(finding.known)
        self.assertIn("Unknown", finding.explanation)

    def test_host_classification(self):
        self.assertEqual(classify_host_pattern("<all_urls>").severity, "CRITICAL")
        self.assertEqual(classify_host_pattern("https://example.com/*").severity, "LOW")
        self.assertEqual(classify_host_pattern("https://*.example.com/*").severity, "MEDIUM")
        self.assertEqual(classify_host_pattern("file:///*").severity, "HIGH")

    def test_kb_copies_identical(self):
        root = Path(__file__).resolve().parents[1]
        a = (root / "data/permissions.json").read_bytes()
        b = (root / "src/dark_ext_auditor/data/permissions.json").read_bytes()
        self.assertEqual(a, b)
        kb = json.loads(a)["permissions"]
        self.assertGreater(len(kb), 100)


class ComboAndScoringTests(unittest.TestCase):
    def test_combos(self):
        names = {c.name for c in detect_combos(
            {"cookies", "tabs", "history", "webRequest", "webRequestBlocking",
             "nativeMessaging", "debugger", "management", "clipboardRead",
             "clipboardWrite", "scripting"},
            ["<all_urls>"], [])}
        for expected in ("cookies + <all_urls>", "webRequest + webRequestBlocking",
                         "tabs + history", "nativeMessaging", "debugger",
                         "management", "clipboardRead", "scripting + all hosts"):
            self.assertIn(expected, names)

    def test_breakdown_sums_to_score_and_caps(self):
        for fixture in (SAFE, RISKY):
            result = audit_path(fixture)
            self.assertEqual(sum(i.points for i in result.score_breakdown),
                             result.score)
            self.assertTrue(0 <= result.score <= 100)

    def test_levels(self):
        self.assertEqual(level_for_score(0), "LOW")
        self.assertEqual(level_for_score(19), "LOW")
        self.assertEqual(level_for_score(20), "MEDIUM")
        self.assertEqual(level_for_score(45), "HIGH")
        self.assertEqual(level_for_score(70), "CRITICAL")
        self.assertEqual(level_for_score(100), "CRITICAL")


class CodeScanTests(unittest.TestCase):
    def test_risky_indicators_and_domains(self):
        result = audit_path(RISKY)
        categories = {i.category for i in result.indicators}
        for expected in ("eval", "function-constructor", "remote-script",
                         "import-scripts-remote", "network-external",
                         "document-cookie", "keyboard-near-input",
                         "obfuscation", "hardcoded-ip"):
            self.assertIn(expected, categories)
        self.assertIn("collect.evil.example", result.external_domains)
        self.assertIn("socket.evil.example", result.external_domains)
        self.assertIn("203.0.113.10", result.external_domains)
        for indicator in result.indicators:
            self.assertGreaterEqual(indicator.line, 1)
            self.assertTrue(indicator.file)

    def test_safe_has_no_indicators(self):
        self.assertEqual(audit_path(SAFE).indicators, [])


class ArchiveTests(unittest.TestCase):
    def test_zip_and_crx3_and_crx2(self):
        payload = make_zip({
            "manifest.json": json.dumps({
                "manifest_version": 3, "name": "Zipped", "version": "1",
                "permissions": ["storage"]}),
            "a.js": "console.log(1);",
        })
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "ext.zip").write_bytes(payload)
            self.assertEqual(audit_path(tmp / "ext.zip").manifest.name, "Zipped")
            (tmp / "ext.xpi").write_bytes(payload)
            self.assertEqual(audit_path(tmp / "ext.xpi").source_type, "xpi")
            crx3 = b"Cr24" + struct.pack("<II", 3, 4) + b"HEAD" + payload
            (tmp / "ext.crx").write_bytes(crx3)
            self.assertEqual(audit_path(tmp / "ext.crx").manifest.name, "Zipped")
            crx2 = b"Cr24" + struct.pack("<III", 2, 3, 2) + b"KEY" + b"SG" + payload
            (tmp / "ext2.crx").write_bytes(crx2)
            self.assertEqual(audit_path(tmp / "ext2.crx").manifest.name, "Zipped")

    def test_zip_slip_rejected(self):
        evil = make_zip({"../evil.txt": "x", "manifest.json": "{}"})
        with self.assertRaises(AuditInputError):
            archive.read_zip_bytes(evil, "evil.zip")

    def test_absolute_and_symlink_rejected(self):
        with self.assertRaises(AuditInputError):
            archive.read_zip_bytes(make_zip({"/etc/passwd": "x"}), "evil.zip")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "/etc/passwd")
            zf.writestr("manifest.json", "{}")
        with self.assertRaises(AuditInputError):
            archive.read_zip_bytes(buf.getvalue(), "evil.zip")

    def test_wrapper_folder_zip(self):
        payload = make_zip({
            "my-ext/manifest.json": json.dumps(
                {"manifest_version": 3, "name": "Wrapped", "version": "1"}),
            "my-ext/a.js": "1;",
        })
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "w.zip"
            path.write_bytes(payload)
            self.assertEqual(audit_path(path).manifest.name, "Wrapped")


class ReportTests(unittest.TestCase):
    def test_html_escaping(self):
        html_text = render_html([audit_path(RISKY)], [])
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)

    def test_json_structure(self):
        data = json.loads(render_json([audit_path(SAFE)], []))
        self.assertEqual(data["tool"], "DARK-EXT-AUDITOR")
        self.assertEqual(data["summary"]["scanned"], 1)
        self.assertIn("data_access", data["results"][0])


class DiscoveryTests(unittest.TestCase):
    def test_fake_profile_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext = root / "Default/Extensions/abcdefgh/1.0_0"
            ext.mkdir(parents=True)
            (ext / "manifest.json").write_text(json.dumps(
                {"manifest_version": 3, "name": "Installed", "version": "1"}))
            profile = root / "abc.default/extensions"
            profile.mkdir(parents=True)
            (profile / "addon.xpi").write_bytes(make_zip({
                "manifest.json": json.dumps(
                    {"manifest_version": 2, "name": "FF", "version": "1"})}))
            found = discover_extensions(extra_roots=[root])
            paths = {str(p) for _b, p in found}
            self.assertIn(str(ext), paths)
            self.assertTrue(any(p.endswith("addon.xpi") for p in paths))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(["--quiet", str(SAFE)])[0], 0)
        self.assertEqual(self.run_cli(["--quiet", str(RISKY)])[0], 3)
        self.assertEqual(self.run_cli(["--quiet", "/no/such/path"])[0], 10)
        self.assertEqual(self.run_cli([])[0], 10)

    def test_banner_on_stderr_json_clean(self):
        code, out, err = self.run_cli(["--format", "json", str(SAFE)])
        self.assertEqual(code, 0)
        self.assertIn("BROWSER EXTENSION PERMISSION AUDITOR", err)
        json.loads(out)  # stdout must be pure JSON

    def test_quiet_and_no_color(self):
        code, out, err = self.run_cli(["--quiet", "--no-color", str(SAFE)])
        self.assertEqual(code, 0)
        self.assertNotIn("AUDITOR v4.0.2", err)
        self.assertNotIn("\033[", out)
        self.assertIn("[LOW]", out)

    def test_min_risk_filter(self):
        code, out, _err = self.run_cli(
            ["--quiet", "--min-risk", "HIGH", str(SAFE), str(RISKY)])
        self.assertEqual(code, 3)  # exit reflects everything scanned
        self.assertNotIn("Safe Notes", out)
        self.assertIn("CRITICAL", out)

    def test_batch_directory(self):
        code, out, _err = self.run_cli(["--quiet", str(FIXTURES)])
        self.assertEqual(code, 3)
        self.assertIn("Safe Notes", out)

    def test_output_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _out, _err = self.run_cli(
                ["--quiet", "--no-color", "--output", tmp, str(RISKY)])
            self.assertEqual(code, 3)
            for name in ("report.txt", "report.json", "report.html"):
                self.assertTrue((Path(tmp) / name).is_file(), name)
            json.loads((Path(tmp) / "report.json").read_text())

    def test_malformed_manifest_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad-ext"
            bad.mkdir()
            (bad / "manifest.json").write_text("{broken")
            code, _out, err = self.run_cli(["--quiet", str(bad)])
            self.assertEqual(code, 10)
            self.assertIn("ERROR", err)
            self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()


class QaRegressionTests(unittest.TestCase):
    """Regression tests from the v4.0.2 QA audit (2026-12-06)."""

    def audit_manifest(self, manifest: dict):
        return audit_files(
            {"manifest.json": json.dumps(manifest).encode()}, "t", "folder")

    def test_wrong_type_manifest_fields_never_crash_or_lie(self):
        result = self.audit_manifest({
            "manifest_version": True, "name": None, "version": None,
            "description": 123, "permissions": "cookies",
            "host_permissions": "<all_urls>", "content_scripts": "x",
            "background": "x", "web_accessible_resources": "x",
            "externally_connectable": {"ids": ["*"]},
            "content_security_policy": 42,
            "update_url": "https://google.com.evil.example/upd.xml"})
        self.assertEqual(result.manifest.name, "Unknown extension")
        self.assertEqual(result.manifest.version, "unknown")
        self.assertIsNone(result.manifest.manifest_version)
        # Bare-string permission/host fields are counted, not dropped.
        self.assertIn("cookies", result.manifest.permissions)
        self.assertIn("<all_urls>", result.manifest.host_permissions)
        self.assertTrue(result.warnings)  # wrong types are reported
        labels = " ".join(i.label for i in result.score_breakdown)
        self.assertIn("ANY other extension", labels)       # ids: ["*"]
        self.assertIn("outside the official store", labels)  # fake google host

    def test_optional_duplicate_of_required_not_double_counted(self):
        result = self.audit_manifest({
            "manifest_version": 3, "name": "X", "version": "1",
            "permissions": ["cookies"], "optional_permissions": ["cookies"],
            "host_permissions": ["<all_urls>"],
            "optional_host_permissions": ["<all_urls>"]})
        labels = [i.label for i in result.score_breakdown]
        self.assertEqual(labels.count("Permission: cookies"), 1)
        self.assertNotIn("Permission: cookies (optional, half points)", labels)
        self.assertEqual(len(result.host_findings), 1)

    def test_optional_only_combination_reported_at_half_points(self):
        result = self.audit_manifest({
            "manifest_version": 3, "name": "X", "version": "1",
            "optional_permissions": ["cookies"],
            "optional_host_permissions": ["<all_urls>"]})
        names = {c.name: c.points for c in result.combos}
        self.assertIn("cookies + <all_urls> (if optional access is approved)",
                      names)
        self.assertEqual(
            names["cookies + <all_urls> (if optional access is approved)"], 8)

    def test_duplicate_zip_entry_refused(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", '{"name": "first"}')
            zf.writestr("./manifest.json", '{"name": "second"}')
        with self.assertRaises(AuditInputError):
            archive.read_zip_bytes(buf.getvalue(), "dup.zip")

    def test_fifo_entry_refused_and_small_compressible_file_ok(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("fifo")
            info.create_system = 3
            info.external_attr = 0o010777 << 16
            zf.writestr(info, "x")
            zf.writestr("manifest.json", "{}")
        with self.assertRaises(AuditInputError):
            archive.read_zip_bytes(buf.getvalue(), "fifo.zip")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", "{}")
            zf.writestr("big.txt", "A" * 100000)  # ratio > 200 but small
        self.assertIn("big.txt", archive.read_zip_bytes(buf.getvalue(), "ok.zip"))

    def test_macosx_wrapper_ignored_and_ambiguous_zip_refused(self):
        payload = make_zip({
            "__MACOSX/manifest.json": json.dumps(
                {"manifest_version": 3, "name": "MAC", "version": "1"}),
            "real-ext/manifest.json": json.dumps(
                {"manifest_version": 3, "name": "REAL", "version": "1"}),
            "real-ext/a.js": "1;"})
        files = archive.read_zip_bytes(payload, "w.zip")
        self.assertEqual(audit_files(files, "w", "zip").manifest.name, "REAL")
        two = make_zip({
            "a/manifest.json": json.dumps(
                {"manifest_version": 3, "name": "A", "version": "1"}),
            "b/manifest.json": json.dumps(
                {"manifest_version": 3, "name": "B", "version": "1"})})
        with self.assertRaises(AuditInputError):
            audit_files(archive.read_zip_bytes(two, "two.zip"), "two", "zip")

    def test_backslash_traversal_and_non_utf8_js(self):
        with self.assertRaises(AuditInputError):
            archive.read_zip_bytes(make_zip(
                {"..\\evil.txt": "x", "manifest.json": "{}"}), "evil.zip")
        result = audit_files({
            "manifest.json": json.dumps(
                {"manifest_version": 3,
                 "name": "<img src=x onerror=alert(1)>", "version": "1"}).encode(),
            "a.js": b"\xff\xfe eval(x) fetch('https://evil.example/x')"},
            "t", "folder")
        self.assertIn("eval", {i.category for i in result.indicators})
        self.assertNotIn("<img src=x onerror=alert(1)>",
                         render_html([result], []))

    def test_cli_professional_behaviour(self):
        cli = CliTests()
        # --profile-root without --auto-scan is a usage error, not ignored.
        self.assertEqual(cli.run_cli(
            ["--quiet", "--profile-root", "/tmp", str(SAFE)])[0], 10)
        # Case-insensitive flag values.
        self.assertEqual(cli.run_cli(
            ["--quiet", "--min-risk", "high", str(SAFE)])[0], 0)
        self.assertEqual(cli.run_cli(
            ["--quiet", "--format", "JSON", str(SAFE)])[0], 0)
        # --output pointing at a file: usage error 10, not internal 11.
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file.txt"
            blocker.write_text("x")
            code, _out, err = cli.run_cli(
                ["--quiet", "--output", str(blocker), str(SAFE)])
            self.assertEqual(code, 10)
            self.assertIn("output", err.lower())

    def test_banner_on_help_and_version(self):
        for argv in (["--help"], ["--version"]):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    main(argv)
            self.assertEqual(ctx.exception.code, 0)
            self.assertIn("BROWSER EXTENSION PERMISSION AUDITOR v4.0.2",
                          err.getvalue())

    def test_narrow_console_width_and_optional_points_display(self):
        from dark_ext_auditor.reports import render_console
        result = self.audit_manifest({
            "manifest_version": 3, "name": "X", "version": "1",
            "optional_permissions": ["cookies"]})
        text = render_console([result], [], use_color=False, width=50)
        for line in text.splitlines():
            self.assertLessEqual(len(line), 50, line)
        self.assertIn("cookies (optional) (+8)", text)  # scored points
        self.assertNotIn("(+16)", text)

    def test_discovery_picks_latest_version_folder(self):
        import os
        import time
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for version, name in (("1.0_0", "Old"), ("2.0_0", "New")):
                ext = root / f"Default/Extensions/abcdefgh/{version}"
                ext.mkdir(parents=True)
                (ext / "manifest.json").write_text(json.dumps(
                    {"manifest_version": 3, "name": name, "version": "1"}))
            old = root / "Default/Extensions/abcdefgh/1.0_0"
            new = root / "Default/Extensions/abcdefgh/2.0_0"
            past = time.time() - 10000
            os.utime(old, (past, past))
            found = [str(p) for _b, p in discover_extensions(extra_roots=[root])]
            self.assertEqual(found, [str(new)])
