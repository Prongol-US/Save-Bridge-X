"""Scanner and binary inspector for Windows Xbox Game Save (SystemAppData\\wgs) directories."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import struct
import uuid

from .backup import sha256_file

FILETIME_EPOCH_DIFF = 116444736000000000  # 100ns ticks between 1601-01-01 and 1970-01-01
_HEX_GUID_RE = re.compile(r"^[0-9A-Fa-f]{32}$")
_CONTAINER_MANIFEST_RE = re.compile(r"^container\.(\d+)$", re.IGNORECASE)


class WgsParseError(ValueError):
    """Raised when a WGS binary index or container manifest cannot be decoded safely."""


@dataclass(frozen=True)
class ContainerEntry:
    """Single logical container record decoded from ``containers.index``."""

    name: str
    alt_name: str
    meta_text: str
    blob_number: int
    unknown_flags: int
    folder_guid: str
    modified_iso: str | None
    unknown_u64: int
    size_bytes: int


@dataclass(frozen=True)
class WgsIndex:
    """Parsed representation of a ``containers.index`` file."""

    path: str
    version: int
    container_count: int
    name: str
    aum_id: str
    timestamp_iso: str | None
    index_id: str
    entries: list[ContainerEntry]
    trailing_bytes: int

    @property
    def is_exact_parse(self) -> bool:
        """True only when every byte in the file was consumed cleanly."""
        return self.trailing_bytes == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "version": self.version,
            "container_count": self.container_count,
            "name": self.name,
            "aum_id": self.aum_id,
            "timestamp_iso": self.timestamp_iso,
            "index_id": self.index_id,
            "trailing_bytes": self.trailing_bytes,
            "is_exact_parse": self.is_exact_parse,
            "entries": [asdict(entry) for entry in self.entries],
        }


@dataclass(frozen=True)
class WgsPackageLocation:
    """Discovered package containing a ``SystemAppData\\wgs`` save directory."""

    package_family_name: str
    wgs_dir: Path
    user_dirs: list[Path]
    has_containers_index: bool
    total_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "package_family_name": self.package_family_name,
            "wgs_dir": str(self.wgs_dir),
            "user_dirs": [str(p) for p in self.user_dirs],
            "has_containers_index": self.has_containers_index,
            "total_bytes": self.total_bytes,
        }


def default_packages_root() -> Path:
    """Return the default Windows UWP/GDK Packages root path."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "Packages"
    return Path.home() / "AppData" / "Local" / "Packages"


def filetime_to_iso(filetime: int) -> str | None:
    """Convert a Windows FILETIME integer into an ISO-8601 UTC string."""
    if filetime <= 0 or filetime < FILETIME_EPOCH_DIFF:
        return None
    try:
        unix_seconds = (filetime - FILETIME_EPOCH_DIFF) / 10_000_000
        return datetime.fromtimestamp(unix_seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


class _BinaryReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self._data) - self.pos

    def read(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self._data):
            raise WgsParseError(
                f"Unexpected end of file at offset {self.pos} (requested {count} bytes, size={len(self._data)})."
            )
        chunk = self._data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def u8(self) -> int:
        return struct.unpack("<B", self.read(1))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def utf16_len_prefixed(self) -> str:
        char_len = self.u32()
        if char_len > 4096:
            raise WgsParseError(
                f"Implausible UTF-16LE string length ({char_len}) at offset {self.pos - 4}. "
                "The WGS schema variant may differ for this title."
            )
        raw = self.read(char_len * 2)
        try:
            return raw.decode("utf-16le").rstrip("\x00")
        except UnicodeDecodeError as exc:
            raise WgsParseError(f"Invalid UTF-16LE string at offset {self.pos - char_len * 2}: {exc}") from exc

    def guid_le(self) -> str:
        return str(uuid.UUID(bytes_le=self.read(16))).upper()


def parse_containers_index(index_path: Path) -> WgsIndex:
    """Parse a WGS ``containers.index`` file (commonly version ``0x0E`` / 14).

    Minor trailing DWORDs or size widths vary slightly across GDK versions. Check
    ``result.is_exact_parse`` (``trailing_bytes == 0``) before relying on offsets for write-back.
    """
    if not index_path.is_file():
        raise WgsParseError(f"containers.index not found: {index_path}")

    reader = _BinaryReader(index_path.read_bytes())
    version = reader.u32()
    container_count = reader.u32()
    if container_count > 5000:
        raise WgsParseError(f"Implausible container count ({container_count}) in {index_path.name}.")

    _header_unk = reader.u32()
    name = reader.utf16_len_prefixed()
    aum_id = reader.utf16_len_prefixed()
    timestamp_iso = filetime_to_iso(reader.u64())
    _header_unk2 = reader.u32()
    index_id = reader.utf16_len_prefixed()
    _header_unk_qword = reader.u64()

    entries: list[ContainerEntry] = []
    for _ in range(container_count):
        c_name = reader.utf16_len_prefixed()
        c_alt = reader.utf16_len_prefixed()
        c_meta = reader.utf16_len_prefixed()
        blob_number = reader.u8()
        unknown_flags = reader.u32()
        folder_guid = reader.guid_le()
        modified_iso = filetime_to_iso(reader.u64())
        unknown_u64 = reader.u64()
        size_bytes = reader.u64()
        entries.append(
            ContainerEntry(
                name=c_name,
                alt_name=c_alt,
                meta_text=c_meta,
                blob_number=blob_number,
                unknown_flags=unknown_flags,
                folder_guid=folder_guid,
                modified_iso=modified_iso,
                unknown_u64=unknown_u64,
                size_bytes=size_bytes,
            )
        )

    return WgsIndex(
        path=str(index_path),
        version=version,
        container_count=container_count,
        name=name,
        aum_id=aum_id,
        timestamp_iso=timestamp_iso,
        index_id=index_id,
        entries=entries,
        trailing_bytes=reader.remaining,
    )


def parse_container_manifest(manifest_path: Path) -> list[dict[str, str]]:
    """Parse a ``container.<N>`` manifest mapping logical blob names to physical GUID filenames.

    Common layout: uint32 version (4 bytes) + uint32 blob_count (4 bytes), followed by
    ``blob_count`` fixed records of 128-byte UTF-16LE name + 16-byte GUID (old/current) + 16-byte GUID (target).
    """
    data = manifest_path.read_bytes()
    if len(data) < 8:
        raise WgsParseError(f"container manifest too short ({len(data)} bytes): {manifest_path}")

    version, count = struct.unpack_from("<II", data, 0)
    record_size = 128 + 16 + 16
    if count > 10000 or 8 + count * record_size > len(data):
        raise WgsParseError(
            f"Unsupported container manifest layout (version={version}, count={count}, size={len(data)})."
        )

    blobs: list[dict[str, str]] = []
    offset = 8
    for _ in range(count):
        raw_name = data[offset : offset + 128]
        blob_name = raw_name.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
        guid_a = str(uuid.UUID(bytes_le=data[offset + 128 : offset + 144])).upper()
        guid_b = str(uuid.UUID(bytes_le=data[offset + 144 : offset + 160])).upper()
        blobs.append(
            {
                "blob_name": blob_name,
                "guid_file_a": guid_a.replace("-", ""),
                "guid_file_b": guid_b.replace("-", ""),
            }
        )
        offset += record_size
    return blobs


def _directory_size(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            fp = Path(root) / name
            if not fp.is_symlink():
                try:
                    total += fp.stat().st_size
                except OSError:
                    continue
    return total


def scan_wgs_packages(packages_root: Path | None = None) -> list[WgsPackageLocation]:
    """Scan ``<packages_root>/*/SystemAppData/wgs`` for Xbox/GDK local save caches."""
    root = packages_root or default_packages_root()
    if not root.exists() or not root.is_dir():
        return []

    found: list[WgsPackageLocation] = []
    for pkg_dir in sorted(root.iterdir()):
        if not pkg_dir.is_dir() or pkg_dir.is_symlink():
            continue
        wgs_dir = pkg_dir / "SystemAppData" / "wgs"
        if not wgs_dir.is_dir() or wgs_dir.is_symlink():
            continue

        # Ignore the WGS temporary staging directory named "t"
        user_dirs = sorted(
            child for child in wgs_dir.iterdir()
            if child.is_dir() and not child.is_symlink() and child.name.lower() != "t"
        )
        has_index = any((ud / "containers.index").is_file() for ud in user_dirs)
        found.append(
            WgsPackageLocation(
                package_family_name=pkg_dir.name,
                wgs_dir=wgs_dir,
                user_dirs=user_dirs,
                has_containers_index=has_index,
                total_bytes=_directory_size(wgs_dir),
            )
        )
    return found


def inspect_wgs_user_dir(user_dir: Path, *, include_hashes: bool = True) -> dict[str, object]:
    """Inspect a single WGS user folder, its ``containers.index``, and all container GUID subfolders."""
    if not user_dir.is_dir():
        raise WgsParseError(f"WGS user directory not found: {user_dir}")

    index_path = user_dir / "containers.index"
    index_summary: dict[str, object] | None = None
    index_error: str | None = None
    if index_path.is_file():
        try:
            index_summary = parse_containers_index(index_path).to_dict()
        except WgsParseError as exc:
            index_error = str(exc)

    containers: list[dict[str, object]] = []
    for child in sorted(user_dir.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        manifests: list[dict[str, object]] = []
        blobs: list[dict[str, object]] = []
        for item in sorted(child.iterdir()):
            if not item.is_file() or item.is_symlink():
                continue
            if _CONTAINER_MANIFEST_RE.match(item.name):
                try:
                    parsed_blobs = parse_container_manifest(item)
                    manifests.append({"file": item.name, "entries": parsed_blobs})
                except WgsParseError as exc:
                    manifests.append({"file": item.name, "error": str(exc)})
            elif _HEX_GUID_RE.match(item.name):
                blob_info: dict[str, object] = {
                    "file": item.name,
                    "size_bytes": item.stat().st_size,
                }
                if include_hashes:
                    blob_info["sha256"] = sha256_file(item)
                blobs.append(blob_info)

        containers.append(
            {
                "folder": child.name,
                "manifests": manifests,
                "blob_files": blobs,
            }
        )

    return {
        "user_dir": str(user_dir),
        "index": index_summary,
        "index_error": index_error,
        "containers": containers,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint wrapper delegating to ``save_bridge_x.cli.main``."""
    from .cli import main as cli_main

    return cli_main(argv)
