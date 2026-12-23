"""Offline unit tests for save_bridge_x.save_packer and auto_push_save."""

from __future__ import annotations

import gzip
import os
import unittest

from save_bridge_x.save_packer import (
    create_key_record,
    detect_blob_format,
    repack_save_blob,
    unpack_save_blob,
    validate_key_url,
)
from save_bridge_x.xbox_client import (
    ConnectedStorageClient,
    HttpResponseData,
    WriteConfirmationError,
    XboxClientError,
    XboxSession,
    auto_push_save,
)


class SavePackerTests(unittest.TestCase):
    def test_key_validation_and_url_allowlist(self) -> None:
        rec = create_key_record("test", os.urandom(32))
        self.assertEqual(rec.bits, 256)
        self.assertEqual(len(rec.fingerprint), 16)
        self.assertNotIn("key_bytes", repr(rec))

        # Allowlisted GitHub HTTPS works
        parsed = validate_key_url("https://raw.githubusercontent.com/org/repo/main/key.json")
        self.assertEqual(parsed.hostname, "raw.githubusercontent.com")

        # Reject non-HTTPS and non-GitHub hosts
        with self.assertRaises(XboxClientError):
            validate_key_url("http://raw.githubusercontent.com/org/repo/main/key.json")
        with self.assertRaises(XboxClientError):
            validate_key_url("https://evil.example/key.json")

        with self.assertRaises(XboxClientError):
            create_key_record("bad", "not-a-valid-key")

    def test_gzip_unpack_and_repack_roundtrip(self) -> None:
        original = b'{"money": 9999, "slot": 1}'
        packed = gzip.compress(original)
        self.assertEqual(detect_blob_format(packed), "gzip")

        unpacked = unpack_save_blob(packed)
        self.assertTrue(unpacked["wasDecompressed"])
        self.assertTrue(unpacked["isEditableText"])
        self.assertEqual(unpacked["detectedFormat"], "json")
        self.assertIn("9999", unpacked["textPreview"])

        repacked = repack_save_blob(original, compress_gzip=True)
        self.assertEqual(detect_blob_format(repacked["payload"]), "gzip")
        self.assertEqual(gzip.decompress(repacked["payload"]), original)

    def test_auto_push_requires_confirmation_and_always_unlocks(self) -> None:
        calls: list[tuple[str, str]] = []
        saved_pre: list[bytes] = []

        def fake_save(_x: str, _s: str, method: str, _sub: str, body: bytes, _st: int | None) -> dict[str, object]:
            if method == "PRE_AUTO_PUSH":
                saved_pre.append(body)
            return {"id": "pre-1"}

        def fake_transport(method: str, url: str, _h: dict[str, str], _b: bytes | None, _t: float) -> HttpResponseData:
            calls.append((method, url))
            if url.endswith("/lock") and method == "PUT":
                return HttpResponseData(200, {"etag": '"lck-1"'}, b"")
            if url.endswith("/lock") and method == "DELETE":
                return HttpResponseData(200, {}, b"")
            if method == "GET":
                return HttpResponseData(200, {"etag": '"obj-1"'}, b"OLD_SAVE")
            if method == "PUT":
                return HttpResponseData(403, {}, b"forbidden")
            raise AssertionError(f"Unexpected: {method} {url}")

        session = XboxSession(xsts_token="tok", uhs="uhs", xuid="2533274790395904")
        client = ConnectedStorageClient(session, transport=fake_transport)
        scid = "11111111-2222-3333-4444-555555555555"

        with self.assertRaises(WriteConfirmationError):
            auto_push_save(client, scid, "SaveSlot1/atom1", b"NEW_SAVE")

        rep = auto_push_save(client, scid, "SaveSlot1/atom1", b"NEW_SAVE", confirm_write=True, save_callback=fake_save)
        self.assertEqual(saved_pre, [b"OLD_SAVE"])
        self.assertTrue(rep["lockAcquired"])
        self.assertTrue(rep["lockReleased"])
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["uploadStatus"], 403)
        self.assertEqual([m for m, _ in calls], ["GET", "PUT", "PUT", "DELETE"])


if __name__ == "__main__":
    unittest.main()
