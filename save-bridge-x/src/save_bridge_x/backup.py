"""Safe timestamped directory snapshots, SHA-256 verification, and guarded restores."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil

MANIFEST_VERSION = 1
DATA_DIR_NAME = "data"
MANIFEST_FILE_NAME = "manifest.json"
_LABEL_SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class BackupError(RuntimeError):
    """Raised when snapshot creation, verification, or restore violates safety checks."""


@dataclass(frozen=True)
class FileRecord:
    """Checksum and size metadata for a single file inside a snapshot."""

    relative_path: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class SnapshotManifest:
    """Serializable manifest stored alongside each snapshot."""

    version: int
    label: str
    created_at: str
    source_path: str
    file_count: int
    total_bytes: int
    files: list[FileRecord]

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "label": self.label,
            "created_at": self.created_at,
            "source_path": self.source_path,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "files": [asdict(record) for record in self.files],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, object]) -> SnapshotManifest:
        raw_files = raw.get("files")
        if not isinstance(raw_files, list):
            raise BackupError("Invalid manifest.json: 'files' must be a list.")
        files: list[FileRecord] = []
        for item in raw_files:
            if not isinstance(item, dict):
                raise BackupError("Invalid manifest.json: file entry must be an object.")
            rel = item.get("relative_path")
            size = item.get("size_bytes")
            digest = item.get("sha256")
            if not isinstance(rel, str) or not isinstance(size, int) or not isinstance(digest, str):
                raise BackupError("Invalid manifest.json: malformed file record fields.")
            files.append(FileRecord(relative_path=rel, size_bytes=size, sha256=digest))

        return cls(
            version=int(raw.get("version", 0)),
            label=str(raw.get("label", "")),
            created_at=str(raw.get("created_at", "")),
            source_path=str(raw.get("source_path", "")),
            file_count=int(raw.get("file_count", len(files))),
            total_bytes=int(raw.get("total_bytes", sum(f.size_bytes for f in files))),
            files=files,
        )


@dataclass(frozen=True)
class RestoreResult:
    """Summary returned after restoring (or dry-running) a snapshot."""

    snapshot_dir: Path
    destination_dir: Path
    restored_files: int
    total_bytes: int
    dry_run: bool
    pre_restore_backup: Path | None = None


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute the lowercase hex SHA-256 digest of a file using streaming reads."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def _sanitize_label(label: str) -> str:
    cleaned = _LABEL_SAFE_RE.sub("_", label.strip()).strip("._-")
    return cleaned[:64] or "snapshot"


def _atomic_write_bytes(target: Path, payload: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    try:
        with tmp.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def _atomic_copy_file(src: Path, dst: Path, chunk_size: int = 1024 * 1024) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.{secrets.token_hex(4)}.tmp")
    try:
        with src.open("rb") as in_fh, tmp.open("wb") as out_fh:
            while chunk := in_fh.read(chunk_size):
                out_fh.write(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        shutil.copystat(src, tmp)
        os.replace(tmp, dst)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def _validate_relative_path(relative_path: str) -> Path:
    """Ensure manifest relative paths cannot escape their destination root."""
    if not relative_path or "\x00" in relative_path:
        raise BackupError(f"Unsafe relative path in manifest: {relative_path!r}")
    normalized = relative_path.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise BackupError(f"Absolute path not permitted in manifest: {relative_path!r}")
    parts = Path(normalized).parts
    if any(part in ("", "..", ".") for part in parts):
        raise BackupError(f"Traversal segment not permitted in manifest: {relative_path!r}")
    return Path(*parts)


def _ensure_within(base_dir: Path, target: Path) -> Path:
    base_resolved = base_dir.resolve()
    target_resolved = target.resolve()
    if target_resolved == base_resolved or not target_resolved.is_relative_to(base_resolved):
        raise BackupError(f"Resolved path escapes target boundary: {target}")
    return target_resolved


def load_manifest(snapshot_dir: Path) -> SnapshotManifest:
    """Load and parse manifest.json from a snapshot directory."""
    manifest_path = snapshot_dir / MANIFEST_FILE_NAME
    if not manifest_path.is_file():
        raise BackupError(f"Snapshot manifest not found: {manifest_path}")
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError(f"Failed to read snapshot manifest: {exc}") from exc
    if not isinstance(raw, dict):
        raise BackupError("Invalid manifest.json: root must be a JSON object.")
    return SnapshotManifest.from_dict(raw)


def create_snapshot(source_dir: Path, backup_root: Path, label: str = "") -> Path:
    """Create a timestamped, SHA-256-verified snapshot of ``source_dir`` inside ``backup_root``.

    Refuses symlinks and rejects placing ``backup_root`` inside ``source_dir`` to avoid
    recursive copying or escaping the save directory.
    """
    src_resolved = source_dir.resolve()
    if not src_resolved.exists() or not src_resolved.is_dir():
        raise BackupError(f"Source directory does not exist: {source_dir}")

    backup_root_resolved = backup_root.resolve()
    if backup_root_resolved == src_resolved or backup_root_resolved.is_relative_to(src_resolved):
        raise BackupError("Backup root cannot be the source directory or nested inside it.")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_label = _sanitize_label(label or src_resolved.name)
    snapshot_dir = backup_root_resolved / f"{safe_label}_{stamp}_{secrets.token_hex(3)}"
    data_dir = snapshot_dir / DATA_DIR_NAME
    data_dir.mkdir(parents=True, exist_ok=False)

    records: list[FileRecord] = []
    total_bytes = 0

    for root, dirs, files in os.walk(src_resolved, followlinks=False):
        root_path = Path(root)
        # Skip symlinked directories for safety
        dirs[:] = sorted(d for d in dirs if not (root_path / d).is_symlink())
        for filename in sorted(files):
            src_file = root_path / filename
            if src_file.is_symlink():
                raise BackupError(f"Refusing to snapshot symlink: {src_file}")
            rel = src_file.relative_to(src_resolved)
            rel_posix = rel.as_posix()
            _validate_relative_path(rel_posix)

            dst_file = data_dir / rel
            _ensure_within(data_dir, dst_file)
            _atomic_copy_file(src_file, dst_file)

            size = dst_file.stat().st_size
            digest = sha256_file(dst_file)
            records.append(FileRecord(relative_path=rel_posix, size_bytes=size, sha256=digest))
            total_bytes += size

    manifest = SnapshotManifest(
        version=MANIFEST_VERSION,
        label=safe_label,
        created_at=datetime.now(timezone.utc).isoformat(),
        source_path=str(src_resolved),
        file_count=len(records),
        total_bytes=total_bytes,
        files=records,
    )
    manifest_bytes = json.dumps(manifest.to_dict(), indent=2).encode("utf-8")
    _atomic_write_bytes(snapshot_dir / MANIFEST_FILE_NAME, manifest_bytes)
    return snapshot_dir


def verify_snapshot(snapshot_dir: Path) -> list[str]:
    """Verify every file recorded in ``manifest.json``. Returns a list of error strings (empty if valid)."""
    errors: list[str] = []
    snap_resolved = snapshot_dir.resolve()
    data_dir = snap_resolved / DATA_DIR_NAME
    if not data_dir.is_dir():
        return [f"Missing snapshot data directory: {data_dir}"]

    try:
        manifest = load_manifest(snap_resolved)
    except BackupError as exc:
        return [str(exc)]

    if manifest.version != MANIFEST_VERSION:
        errors.append(f"Unsupported manifest version: {manifest.version}")

    for record in manifest.files:
        try:
            rel = _validate_relative_path(record.relative_path)
            file_path = _ensure_within(data_dir, data_dir / rel)
        except BackupError as exc:
            errors.append(str(exc))
            continue

        if not file_path.is_file() or file_path.is_symlink():
            errors.append(f"Missing or unsafe snapshot file: {record.relative_path}")
            continue

        actual_size = file_path.stat().st_size
        if actual_size != record.size_bytes:
            errors.append(
                f"Size mismatch for {record.relative_path}: expected {record.size_bytes}, got {actual_size}"
            )
            continue

        actual_sha = sha256_file(file_path)
        if actual_sha != record.sha256:
            errors.append(
                f"SHA-256 mismatch for {record.relative_path}: expected {record.sha256}, got {actual_sha}"
            )

    return errors


def restore_snapshot(
    snapshot_dir: Path,
    destination_dir: Path,
    *,
    dry_run: bool = False,
    overwrite: bool = False,
) -> RestoreResult:
    """Restore a verified snapshot to ``destination_dir`` with path and overwrite safeguards.

    - Always verifies manifest checksums before writing anything.
    - Refuses to restore into a snapshot directory itself.
    - Refuses to overwrite a non-empty destination unless ``overwrite=True``.
    - Takes an automatic pre-restore backup alongside the snapshot when overwriting a non-empty directory.
    """
    snap_resolved = snapshot_dir.resolve()
    dest_resolved = destination_dir.resolve()

    if dest_resolved == snap_resolved or dest_resolved.is_relative_to(snap_resolved):
        raise BackupError("Destination directory cannot be inside the snapshot directory.")

    errors = verify_snapshot(snap_resolved)
    if errors:
        raise BackupError("Snapshot failed integrity verification: " + "; ".join(errors))

    manifest = load_manifest(snap_resolved)
    data_dir = snap_resolved / DATA_DIR_NAME

    dest_has_content = dest_resolved.exists() and any(dest_resolved.iterdir())
    if dest_has_content and not overwrite:
        raise BackupError(
            f"Destination '{destination_dir}' is not empty. Pass overwrite=True (--overwrite) to replace files."
        )

    pre_backup: Path | None = None
    if not dry_run:
        if dest_has_content and overwrite:
            pre_backup = create_snapshot(dest_resolved, snap_resolved.parent, label="pre_restore")
        dest_resolved.mkdir(parents=True, exist_ok=True)
        for record in manifest.files:
            rel = _validate_relative_path(record.relative_path)
            src_file = _ensure_within(data_dir, data_dir / rel)
            dst_file = _ensure_within(dest_resolved, dest_resolved / rel)
            _atomic_copy_file(src_file, dst_file)

    return RestoreResult(
        snapshot_dir=snap_resolved,
        destination_dir=dest_resolved,
        restored_files=len(manifest.files),
        total_bytes=manifest.total_bytes,
        dry_run=dry_run,
        pre_restore_backup=pre_backup,
    )
