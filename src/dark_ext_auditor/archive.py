"""Safe, in-memory reading of extension folders and archives.

Nothing is extracted to disk and nothing is executed. Archives are read
with zipfile in memory after strict path/size checks (zip-slip, absolute
paths, symlink entries, compression-ratio sanity).
"""

from __future__ import annotations

import io
import os
import struct
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from .errors import AuditInputError

MAX_FILES = 2000
MAX_FILE_BYTES = 10 * 1024 * 1024          # 10 MiB per file
MAX_TOTAL_BYTES = 50 * 1024 * 1024         # 50 MiB total uncompressed
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024      # 100 MiB archive on disk
MAX_COMPRESSION_RATIO = 200                # uncompressed / compressed
# Ratio check only applies to larger files: a small, highly compressible
# text file (e.g. 100 KB of repeated characters) is legitimate and is
# already bounded by the per-file/total size limits above.
RATIO_CHECK_MIN_BYTES = 1024 * 1024


def _check_entry_name(name: str) -> str:
    """Validate one archive entry name; return its normalised posix path."""
    if not name:
        raise AuditInputError("Archive contains an entry with an empty name.")
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or normalised.startswith("//"):
        raise AuditInputError(f"Unsafe archive entry (absolute path): {name!r}")
    # Windows drive paths such as C:/evil
    if len(normalised) >= 2 and normalised[1] == ":":
        raise AuditInputError(f"Unsafe archive entry (drive path): {name!r}")
    parts = PurePosixPath(normalised).parts
    if ".." in parts:
        raise AuditInputError(
            f"Unsafe archive entry (path traversal / zip-slip): {name!r}"
        )
    # Normalise away "." and empty segments ("./manifest.json" and
    # "a//b.js" become "manifest.json" / "a/b.js") so duplicate
    # detection and manifest lookup see the real path.
    clean = [part for part in parts if part not in (".", "")]
    if not clean:
        raise AuditInputError(f"Archive entry has no usable path: {name!r}")
    result = "/".join(clean)
    if normalised.endswith("/"):
        result += "/"
    return result


def _is_symlink_entry(info: zipfile.ZipInfo) -> bool:
    # Unix file type lives in the high 16 bits of external_attr.
    mode = (info.external_attr >> 16) & 0xFFFF
    return (mode & 0o170000) == 0o120000


def _is_non_regular_entry(info: zipfile.ZipInfo) -> bool:
    """True for FIFO/device/socket entries (never valid in an extension).

    A zero mode means the archiver recorded no Unix type (common for
    Windows-created ZIPs); those entries are treated as regular files.
    """
    mode = (info.external_attr >> 16) & 0xFFFF
    file_type = mode & 0o170000
    return file_type not in (0, 0o100000, 0o040000, 0o120000)


def read_zip_bytes(data: bytes, source_label: str) -> dict[str, bytes]:
    """Read a ZIP payload from memory into {posix_path: bytes}, safely."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise AuditInputError(f"{source_label}: not a valid ZIP/CRX/XPI file ({exc}).") from exc

    files: dict[str, bytes] = {}
    total = 0
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if len(infos) > MAX_FILES:
        raise AuditInputError(
            f"{source_label}: too many files in archive ({len(infos)} > {MAX_FILES})."
        )
    for info in infos:
        path = _check_entry_name(info.filename)
        if path in files:
            # A second entry with the same path would silently replace
            # the first (classic manifest-swap trick). Refuse it.
            raise AuditInputError(
                f"{source_label}: duplicate archive entry refused: {path!r}")
        if _is_symlink_entry(info):
            raise AuditInputError(f"{source_label}: symlink entry refused: {info.filename!r}")
        if _is_non_regular_entry(info):
            raise AuditInputError(
                f"{source_label}: non-regular file entry refused: {info.filename!r}")
        if info.file_size > MAX_FILE_BYTES:
            raise AuditInputError(
                f"{source_label}: file too large: {info.filename!r} "
                f"({info.file_size} bytes > {MAX_FILE_BYTES})."
            )
        total += info.file_size
        if total > MAX_TOTAL_BYTES:
            raise AuditInputError(f"{source_label}: archive expands beyond {MAX_TOTAL_BYTES} bytes.")
        if (info.file_size > RATIO_CHECK_MIN_BYTES and info.compress_size > 0
                and info.file_size / max(info.compress_size, 1) > MAX_COMPRESSION_RATIO):
            raise AuditInputError(
                f"{source_label}: suspicious compression ratio for {info.filename!r} "
                "(possible zip bomb); refused."
            )
        try:
            files[path] = archive.read(info)
        except (RuntimeError, zipfile.BadZipFile, OSError, EOFError,
                    NotImplementedError, zlib.error) as exc:
            raise AuditInputError(f"{source_label}: cannot read {info.filename!r} ({exc}).") from exc
    if not files:
        raise AuditInputError(f"{source_label}: archive contains no files.")
    return files


def crx_zip_payload(data: bytes, source_label: str) -> bytes:
    """Strip a CRX2/CRX3 header and return the embedded ZIP payload.

    The CRX signature is NOT verified (documented limitation); we only
    locate the ZIP so its manifest/code can be statically audited.
    """
    if len(data) < 16 or data[:4] != b"Cr24":
        raise AuditInputError(f"{source_label}: not a CRX file (missing 'Cr24' magic).")
    version = struct.unpack_from("<I", data, 4)[0]
    if version == 2:
        if len(data) < 16:
            raise AuditInputError(f"{source_label}: truncated CRX2 header.")
        pubkey_len, sig_len = struct.unpack_from("<II", data, 8)
        offset = 16 + pubkey_len + sig_len
    elif version == 3:
        if len(data) < 12:
            raise AuditInputError(f"{source_label}: truncated CRX3 header.")
        header_len = struct.unpack_from("<I", data, 8)[0]
        offset = 12 + header_len
    else:
        raise AuditInputError(f"{source_label}: unsupported CRX version {version}.")
    if offset >= len(data):
        raise AuditInputError(f"{source_label}: CRX header is larger than the file.")
    payload = data[offset:]
    if not payload.startswith(b"PK"):
        raise AuditInputError(f"{source_label}: CRX payload is not a ZIP archive.")
    return payload


def read_archive_file(path: Path) -> tuple[dict[str, bytes], str]:
    """Read a .crx/.xpi/.zip file. Returns (files, source_type)."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise AuditInputError(f"Cannot read {path}: {exc}") from exc
    if size > MAX_ARCHIVE_BYTES:
        raise AuditInputError(f"{path}: file too large ({size} bytes > {MAX_ARCHIVE_BYTES}).")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise AuditInputError(f"Cannot read {path}: {exc}") from exc
    suffix = path.suffix.lower()
    if suffix == ".crx":
        return read_zip_bytes(crx_zip_payload(data, str(path)), str(path)), "crx"
    if suffix in {".xpi", ".zip"}:
        return read_zip_bytes(data, str(path)), suffix.lstrip(".")
    raise AuditInputError(f"{path}: unsupported file type {suffix!r} (use .crx, .xpi or .zip).")


def read_folder(path: Path) -> tuple[dict[str, bytes], list[str]]:
    """Read an unpacked extension folder without following symlinks.

    Symlinked files/directories are skipped (with a warning) so a scan
    can never wander outside the extension root.
    """
    warnings: list[str] = []
    files: dict[str, bytes] = {}
    total = 0
    root = path.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Never descend into symlinked directories.
        kept = []
        for dirname in dirnames:
            full = Path(dirpath) / dirname
            if full.is_symlink():
                warnings.append(f"Skipped symlinked directory: {full.relative_to(root)}")
            elif dirname in {".git", "__pycache__"}:
                # VCS/cache internals are not extension code. Everything
                # else (including node_modules) IS scanned, exactly as
                # in an archive, so code cannot hide from the audit.
                continue
            else:
                kept.append(dirname)
        dirnames[:] = kept
        for filename in filenames:
            full = Path(dirpath) / filename
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                warnings.append(f"Skipped symlinked file: {rel}")
                continue
            if len(files) >= MAX_FILES:
                raise AuditInputError(f"{path}: too many files (> {MAX_FILES}).")
            try:
                size = full.stat().st_size
            except OSError as exc:
                warnings.append(f"Could not stat {rel}: {exc}")
                continue
            if size > MAX_FILE_BYTES:
                warnings.append(f"Skipped oversized file ({size} bytes): {rel}")
                continue
            total += size
            if total > MAX_TOTAL_BYTES:
                raise AuditInputError(f"{path}: folder content exceeds {MAX_TOTAL_BYTES} bytes.")
            try:
                files[rel] = full.read_bytes()
            except OSError as exc:
                warnings.append(f"Could not read {rel}: {exc}")
    if not files:
        raise AuditInputError(f"{path}: folder contains no readable files.")
    return files, warnings


def locate_manifest(files: dict[str, bytes]) -> tuple[str, dict[str, bytes]]:
    """Find manifest.json (root, or one wrapper folder deep) and rebase paths."""
    if "manifest.json" in files:
        return "manifest.json", files
    candidates = sorted(
        p for p in files
        if p.endswith("/manifest.json") and p.count("/") == 1
        and not p.startswith("__MACOSX/")
    )
    if not candidates:
        raise AuditInputError(
            "No manifest.json found. Is this really a browser extension "
            "(unpacked folder, .crx, .xpi or .zip)?"
        )
    if len(candidates) > 1:
        raise AuditInputError(
            "More than one extension found inside this archive/folder ("
            + ", ".join(candidates)
            + "). Audit one extension at a time, or use batch mode on a "
              "folder containing the separate extensions.")
    manifest_path = candidates[0]
    prefix = manifest_path[: -len("manifest.json")]
    rebased = {
        p[len(prefix):]: content
        for p, content in files.items()
        if p.startswith(prefix)
    }
    return "manifest.json", rebased
