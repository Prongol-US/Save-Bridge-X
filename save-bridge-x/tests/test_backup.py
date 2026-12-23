"""Offline unit tests for save_bridge_x.backup."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from save_bridge_x.backup import (
    BackupError,
    MANIFEST_FILE_NAME,
    create_snapshot,
    restore_snapshot,
    verify_snapshot,
)


class BackupTests(unittest.TestCase):
    def test_snapshot_verify_and_restore_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "wgs_source"
            nested = source / "ABCD1234"
            nested.mkdir(parents=True)
            (source / "containers.index").write_bytes(b"index-bytes-01")
            (nested / "blob_a").write_bytes(b"\x01\x02\x03save-payload")

            backup_root = base / "backups"
            snap_dir = create_snapshot(source, backup_root, label="test game!")
            self.assertTrue((snap_dir / MANIFEST_FILE_NAME).is_file())
            self.assertEqual(verify_snapshot(snap_dir), [])

            restore_dir = base / "restored"
            dry = restore_snapshot(snap_dir, restore_dir, dry_run=True)
            self.assertTrue(dry.dry_run)
            self.assertFalse(restore_dir.exists())

            res = restore_snapshot(snap_dir, restore_dir)
            self.assertEqual(res.restored_files, 2)
            self.assertEqual((restore_dir / "containers.index").read_bytes(), b"index-bytes-01")
            self.assertEqual((restore_dir / "ABCD1234" / "blob_a").read_bytes(), b"\x01\x02\x03save-payload")

    def test_verify_detects_tampered_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "src"
            source.mkdir()
            (source / "save.dat").write_bytes(b"original-data")
            snap_dir = create_snapshot(source, base / "backups", label="tamper")

            # Tamper with same length so SHA-256 mismatch path is exercised
            (snap_dir / "data" / "save.dat").write_bytes(b"modified-data")
            errors = verify_snapshot(snap_dir)
            self.assertEqual(len(errors), 1)
            self.assertIn("SHA-256 mismatch", errors[0])

            with self.assertRaises(BackupError):
                restore_snapshot(snap_dir, base / "out")

    def test_restore_rejects_traversal_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "src"
            source.mkdir()
            (source / "ok.bin").write_bytes(b"abc")
            snap_dir = create_snapshot(source, base / "backups", label="evil")

            manifest_path = snap_dir / MANIFEST_FILE_NAME
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
            raw["files"][0]["relative_path"] = "../escape.bin"
            manifest_path.write_text(json.dumps(raw), encoding="utf-8")

            with self.assertRaises(BackupError):
                restore_snapshot(snap_dir, base / "dest")

    def test_restore_requires_overwrite_and_creates_pre_restore_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "src"
            source.mkdir()
            (source / "file.bin").write_bytes(b"new-version")
            snap_dir = create_snapshot(source, base / "backups", label="v2")

            dest = base / "dest"
            dest.mkdir()
            (dest / "file.bin").write_bytes(b"old-version")

            with self.assertRaises(BackupError):
                restore_snapshot(snap_dir, dest, overwrite=False)

            res = restore_snapshot(snap_dir, dest, overwrite=True)
            self.assertIsNotNone(res.pre_restore_backup)
            assert res.pre_restore_backup is not None
            self.assertEqual((res.pre_restore_backup / "data" / "file.bin").read_bytes(), b"old-version")
            self.assertEqual((dest / "file.bin").read_bytes(), b"new-version")

    def test_snapshot_rejects_backup_inside_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "src"
            source.mkdir()
            with self.assertRaises(BackupError):
                create_snapshot(source, source / "nested_backups")


if __name__ == "__main__":
    unittest.main()
