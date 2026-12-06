"""Command-line interface.

Exit codes (documented, CI-friendly):
  0 = highest risk LOW      1 = MEDIUM      2 = HIGH      3 = CRITICAL
 10 = usage / input error (including bad flags and unreadable inputs)
 11 = unexpected internal error
(--help exits 0, as usual for CLI tools.)

The ASCII banner is printed to STDERR at every launch (unless --quiet)
so that JSON on STDOUT stays machine-clean.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from . import __version__
from .auditor import audit_path, expand_batch_container, is_single_extension_dir
from .banner import BANNER
from .discovery import discover_extensions
from .errors import AuditInputError
from .models import AuditError, AuditResult
from .reports import render_console, render_html, render_json
from .scoring import LEVELS

EXIT_BY_LEVEL = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
EXIT_USAGE = 10
EXIT_INTERNAL = 11


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse errors -> exit 10
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="dark-ext-auditor",
        description=(
            "DARK-EXT-AUDITOR v" + __version__ + " by DARK IBRAHIM. "
            "Statically audit browser extensions: what data can each "
            "extension really access? Defensive/educational, fully offline. "
            "Extension code is never run, installed or modified."
        ),
        epilog=(
            "Examples:\n"
            "  dark-ext-auditor extension.crx\n"
            "  dark-ext-auditor ./unpacked-extension/\n"
            "  dark-ext-auditor --auto-scan\n"
            "  dark-ext-auditor --min-risk HIGH --quiet ~/my-extensions/\n"
            "  dark-ext-auditor --output report/ addon.xpi\n"
            "  dark-ext-auditor --format json extension.zip > report.json\n\n"
            "Exit codes: 0 LOW, 1 MEDIUM, 2 HIGH, 3 CRITICAL, "
            "10 usage/input error, 11 internal error. "
            "Banner goes to stderr (unless --quiet) so JSON stdout stays clean."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="*",
                        help="Extension folder(s), .crx/.xpi/.zip file(s), or a "
                             "folder containing many extensions (batch mode).")
    parser.add_argument("--auto-scan", action="store_true",
                        help="Find installed extensions in local browser profiles "
                             "(Chrome/Chromium/Brave/Edge/Firefox) and audit them.")
    parser.add_argument("--profile-root", action="append", default=[], metavar="DIR",
                        help="With --auto-scan: scan only this profile root "
                             "(repeatable). Useful for custom profile locations.")
    parser.add_argument("--batch", action="store_true",
                        help="Treat each given directory as a container of many "
                             "extensions/archives (batch mode).")
    parser.add_argument("--format", type=str.lower,
                        choices=["console", "json", "html"],
                        default="console", help="Output format (default: console).")
    parser.add_argument("--output", metavar="DIR",
                        help="Write report file(s) into DIR: report.json + "
                             "report.html + report.txt for console format, or the "
                             "single chosen format file.")
    parser.add_argument("--min-risk", type=str.upper, choices=LEVELS,
                        default="LOW", metavar="LEVEL",
                        help="Only show extensions at or above this risk level "
                             "(LOW/MEDIUM/HIGH/CRITICAL). Exit code still "
                             "reflects everything scanned.")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress banner; one summary line per extension.")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable ANSI colours in console output.")
    parser.add_argument("--version", action="version",
                        version=f"DARK-EXT-AUDITOR {__version__} by DARK IBRAHIM")
    return parser


def _collect_targets(args: argparse.Namespace) -> tuple[list[Path], list[AuditError]]:
    targets: list[Path] = []
    errors: list[AuditError] = []
    if args.auto_scan:
        roots = [Path(p) for p in args.profile_root] or None
        found = discover_extensions(extra_roots=roots)
        if not found:
            errors.append(AuditError(
                "auto-scan",
                "No installed extensions found in known browser profile "
                "locations. Profile paths differ between systems/versions; "
                "try --profile-root DIR with your browser profile folder, "
                "or audit an extension folder/.crx/.xpi directly."))
        targets.extend(path for _browser, path in found)
    for raw in args.paths:
        path = Path(raw).expanduser()
        if not path.exists():
            errors.append(AuditError(raw, "Path does not exist."))
            continue
        if path.is_dir() and (args.batch or not is_single_extension_dir(path)):
            try:
                children = expand_batch_container(path)
            except AuditInputError as exc:
                errors.append(AuditError(raw, str(exc)))
                continue
            if children:
                targets.extend(children)
            elif is_single_extension_dir(path):
                targets.append(path)
            else:
                errors.append(AuditError(
                    raw, "Directory contains no extension (no manifest.json) "
                         "and no .crx/.xpi/.zip children to batch-scan."))
        else:
            targets.append(path)
    return targets, errors


def _terminal_width() -> int:
    """Console box width: full 78 on desktop, narrower on phone terminals."""
    try:
        columns = shutil.get_terminal_size().columns
    except OSError:
        return 78
    return max(44, min(78, columns - 1)) if columns else 78


def main(argv: list[str] | None = None) -> int:
    # Banner at every launch (including --help/--version/errors),
    # on stderr so stdout stays clean; --quiet suppresses it.
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--quiet" not in raw_argv:
        print(BANNER, file=sys.stderr)
        print(file=sys.stderr)
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.profile_root and not args.auto_scan:
        parser.print_usage(sys.stderr)
        print("dark-ext-auditor: error: --profile-root only works "
              "together with --auto-scan.", file=sys.stderr)
        return EXIT_USAGE

    if not args.paths and not args.auto_scan:
        parser.print_usage(sys.stderr)
        print("dark-ext-auditor: error: give at least one extension path, "
              "or use --auto-scan.", file=sys.stderr)
        return EXIT_USAGE

    try:
        targets, errors = _collect_targets(args)
        results: list[AuditResult] = []
        for target in targets:
            try:
                results.append(audit_path(target))
            except AuditInputError as exc:
                errors.append(AuditError(str(target), str(exc)))

        if not results and errors:
            # Still emit a machine-readable report if asked.
            if args.format == "json" and not args.output:
                print(render_json(results, errors))
            elif args.format == "html" and not args.output:
                print(render_html(results, errors))
            else:
                for err in errors:
                    print(f"ERROR: {err.source}: {err.error}", file=sys.stderr)
            if args.output:
                _write_output(args, results, errors)
            return EXIT_USAGE

        min_index = LEVELS.index(args.min_risk)
        shown = [r for r in results if LEVELS.index(r.level) >= min_index]

        if args.output:
            written = _write_output(args, shown, errors)
            if not args.quiet:
                for path in written:
                    print(f"Report written: {path}", file=sys.stderr)
            if args.format == "console":
                print(render_console(shown, errors,
                                     use_color=not args.no_color and sys.stdout.isatty(),
                                     quiet=args.quiet, width=_terminal_width()))
                if not shown and results:
                    print(f"No extensions at or above --min-risk {args.min_risk} "
                          f"({len(results)} scanned, all below).")
        elif args.format == "json":
            print(render_json(shown, errors))
        elif args.format == "html":
            print(render_html(shown, errors))
        else:
            print(render_console(shown, errors,
                                 use_color=not args.no_color and sys.stdout.isatty(),
                                 quiet=args.quiet, width=_terminal_width()))
            if not shown and results:
                print(f"No extensions at or above --min-risk {args.min_risk} "
                      f"({len(results)} scanned, all below).")

        if errors:
            return EXIT_USAGE
        highest = max((EXIT_BY_LEVEL[r.level] for r in results), default=0)
        return highest
    except AuditInputError as exc:
        print(f"dark-ext-auditor: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except BrokenPipeError:
        return EXIT_USAGE
    except Exception as exc:  # clean message, no traceback for end users
        print(f"dark-ext-auditor: internal error: {exc}", file=sys.stderr)
        return EXIT_INTERNAL


def _write_output(args: argparse.Namespace, results: list[AuditResult],
                  errors: list[AuditError]) -> list[Path]:
    out_dir = Path(args.output).expanduser()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise AuditInputError(
            f"Cannot create output directory {out_dir}: {exc}. "
            "Give --output a folder path you can write to.") from exc
    written: list[Path] = []
    if args.format == "json":
        files = {"report.json": render_json(results, errors)}
    elif args.format == "html":
        files = {"report.html": render_html(results, errors)}
    else:
        files = {
            "report.txt": render_console(results, errors, use_color=False),
            "report.json": render_json(results, errors),
            "report.html": render_html(results, errors),
        }
    for name, content in files.items():
        path = out_dir / name
        try:
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            raise AuditInputError(
                f"Cannot write report file {path}: {exc}. "
                "Check the --output folder is writable.") from exc
        written.append(path)
    return written


if __name__ == "__main__":
    raise SystemExit(main())
