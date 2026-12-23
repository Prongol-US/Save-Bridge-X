"""Offline unit tests for save_bridge_x.wgs_parser and CLI smoke checks."""

from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
import uuid

from save_bridge_x.cli import main as cli_main
from save_bridge_x.wgs_parser import (
    inspect_wgs_user_dir,
    parse_container_manifest,
    parse_containers_index,
    scan_wgs_packages,
)


def _utf16_prefixed(text: str) -> bytes:
    encoded = text.encode("utf-16le")
    return struct.pack("<I", len(text)) + encoded


def _build_containers_index(
    name: str = "TestGame",
    aum_id: str = "Publisher.TestGame_8wekyb3d8bbwe!App",
    index_id: str = "idx-1",
    entry_name: str = "SaveSlot1",
    blob_number: int = 1,
    folder_guid: uuid.UUID | None = None,
    size_bytes: int = 1234,
    trailing: bytes = b"",
) -> tuple[bytes, uuid.UUID]:
    guid = folder_guid or uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00")
    filetime = 133500000000000000  # valid UTC FILETIME

    header = (
        struct.pack("<III", 14, 1, 0)
        + _utf16_prefixed(name)
        + _utf16_prefixed(aum_id)
        + struct.pack("<Q", filetime)
        + struct.pack("<I", 0)
        + _utf16_prefixed(index_id)
        + struct.pack("<Q", 0)
    )
    entry = (
        _utf16_prefixed(entry_name)
        + _utf16_prefixed(entry_name)
        + _utf16_prefixed("manual")
        + struct.pack("<BI", blob_number, 0)
        + guid.bytes_le
        + struct.pack("<QQQ", filetime, 0, size_bytes)
    )
    return header + entry + trailing, guid


def _build_container_manifest(blob_name: str, guid_a: uuid.UUID, guid_b: uuid.UUID) -> bytes:
    raw_name = blob_name.encode("utf-16le").ljust(128, b"\x00")[:128]
    return struct.pack("<II", 4, 1) + raw_name + guid_a.bytes_le + guid_b.bytes_le


class WgsParserTests(unittest.TestCase):
    def test_parse_containers_index_exact_and_trailing_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            idx_path = Path(tmp) / "containers.index"
            blob, guid = _build_containers_index(size_bytes=4096)
            idx_path.write_bytes(blob)

            parsed = parse_containers_index(idx_path)
            self.assertTrue(parsed.is_exact_parse)
            self.assertEqual(parsed.version, 14)
            self.assertEqual(parsed.container_count, 1)
            self.assertEqual(parsed.entries[0].name, "SaveSlot1")
            self.assertEqual(parsed.entries[0].blob_number, 1)
            self.assertEqual(parsed.entries[0].folder_guid, str(guid).upper())
            self.assertEqual(parsed.entries[0].size_bytes, 4096)
            self.assertIsNotNone(parsed.entries[0].modified_iso)

            idx_trailing = Path(tmp) / "containers_extra.index"
            idx_trailing.write_bytes(blob + b"\xaa\xbb")
            parsed_extra = parse_containers_index(idx_trailing)
            self.assertFalse(parsed_extra.is_exact_parse)
            self.assertEqual(parsed_extra.trailing_bytes, 2)

    def test_scan_and_inspect_custom_packages_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg_root = Path(tmp) / "Packages"
            wgs_dir = pkg_root / "Studio.MyGame_abc123" / "SystemAppData" / "wgs"
            user_dir = wgs_dir / "0009000001234567_00000000000000000000000000000001"
            (wgs_dir / "t").mkdir(parents=True)  # staging dir should be ignored
            user_dir.mkdir(parents=True)

            idx_bytes, folder_guid = _build_containers_index()
            (user_dir / "containers.index").write_bytes(idx_bytes)

            c_dir = user_dir / folder_guid.hex.upper()
            c_dir.mkdir()
            blob_guid = uuid.UUID("aabbccdd-1122-3344-5566-778899aabbcc")
            (c_dir / "container.1").write_bytes(_build_container_manifest("slot1.sav", blob_guid, blob_guid))
            (c_dir / blob_guid.hex.upper()).write_bytes(b"SAVEDATA")

            packages = scan_wgs_packages(pkg_root)
            self.assertEqual(len(packages), 1)
            self.assertEqual(packages[0].package_family_name, "Studio.MyGame_abc123")
            self.assertTrue(packages[0].has_containers_index)
            self.assertEqual(len(packages[0].user_dirs), 1)

            manifest_entries = parse_container_manifest(c_dir / "container.1")
            self.assertEqual(manifest_entries[0]["blob_name"], "slot1.sav")
            self.assertEqual(manifest_entries[0]["guid_file_a"], blob_guid.hex.upper())

            inspection = inspect_wgs_user_dir(user_dir)
            containers = inspection["containers"]
            self.assertIsInstance(containers, list)
            self.assertEqual(len(containers), 1)

            # CLI scan --json smoke test
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["scan", "--root", str(pkg_root), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload), 1)
            self.assertEqual(payload[0]["package_family_name"], "Studio.MyGame_abc123")


if __name__ == "__main__":
    unittest.main()
