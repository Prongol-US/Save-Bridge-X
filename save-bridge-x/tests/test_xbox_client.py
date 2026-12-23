"""Offline unit tests for save_bridge_x.xbox_client with mocked HTTP responses."""

from __future__ import annotations

import io
import json
import unittest
import zipfile

from save_bridge_x.xbox_client import (
    ConnectedStorageClient,
    HttpResponseData,
    WriteConfirmationError,
    XboxAuthClient,
    XboxClientError,
    XboxSession,
    auto_pull_saves,
    build_connected_storage_url,
    build_store_zip,
    extract_discovered_entries,
    redact_headers,
)


def _json_response(status: int, payload: dict[str, object], headers: dict[str, str] | None = None) -> HttpResponseData:
    return HttpResponseData(
        status=status,
        headers=headers or {"content-type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
    )


class XboxClientTests(unittest.TestCase):
    def test_url_builder_validates_scope_and_blocks_traversal(self) -> None:
        url, path = build_connected_storage_url(
            "2533274790395904",
            "11111111-2222-3333-4444-555555555555",
            "containers/SaveSlot1",
        )
        self.assertEqual(
            url,
            "https://titlestorage.xboxlive.com/connectedstorage/users/xuid(2533274790395904)/scids/11111111-2222-3333-4444-555555555555/containers/SaveSlot1",
        )
        self.assertTrue(path.startswith("/connectedstorage/users/xuid("))

        with self.assertRaises(XboxClientError):
            build_connected_storage_url("not-a-number", "11111111-2222-3333-4444-555555555555")
        with self.assertRaises(XboxClientError):
            build_connected_storage_url("12345", "bad-scid")
        with self.assertRaises(XboxClientError):
            build_connected_storage_url("12345", "11111111-2222-3333-4444-555555555555", "../secret")
        with self.assertRaises(XboxClientError):
            build_connected_storage_url("12345", "11111111-2222-3333-4444-555555555555", "https://evil.example/")

    def test_device_code_to_xsts_and_token_redaction(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_transport(method: str, url: str, _headers: dict[str, str], _body: bytes | None, _timeout: float) -> HttpResponseData:
            calls.append((method, url))
            if url.endswith("/devicecode"):
                return _json_response(
                    200,
                    {
                        "device_code": "dc-secret",
                        "user_code": "ABCD-1234",
                        "verification_uri": "https://microsoft.com/link",
                        "expires_in": 900,
                        "interval": 5,
                        "message": "Enter ABCD-1234",
                    },
                )
            if url.endswith("/token"):
                return _json_response(200, {"access_token": "msa-secret-token"})
            if url.endswith("/user/authenticate"):
                return _json_response(200, {"Token": "user-secret-token"})
            if url.endswith("/xsts/authorize"):
                return _json_response(
                    200,
                    {
                        "Token": "xsts-secret-token",
                        "NotAfter": "2026-12-24T00:00:00Z",
                        "DisplayClaims": {"xui": [{"uhs": "uhs-secret", "xid": "2533274790395904", "gtg": "PlayerOne"}]},
                    },
                )
            if "titlehub.xboxlive.com" in url:
                return _json_response(
                    200,
                    {
                        "titles": [
                            {
                                "name": "Demo Title",
                                "titleId": "123456789",
                                "serviceConfigId": "11111111-2222-3333-4444-555555555555",
                                "pfn": "Studio.Demo_8wekyb3d8bbwe",
                                "devices": ["XboxSeries", "PC"],
                            }
                        ]
                    },
                )
            raise AssertionError(f"Unexpected URL: {url}")

        auth = XboxAuthClient(client_id="public-test-client", transport=fake_transport)
        prompt = auth.start_device_code()
        self.assertNotIn("dc-secret", repr(prompt))

        session = XboxSession()
        status = auth.poll_device_code_once(prompt, session)
        self.assertEqual(status, "authorized")

        auth.exchange_for_xsts(session)
        self.assertTrue(session.is_authenticated)
        rendered = repr(session)
        self.assertNotIn("msa-secret-token", rendered)
        self.assertNotIn("user-secret-token", rendered)
        self.assertNotIn("xsts-secret-token", rendered)
        self.assertNotIn("uhs-secret", rendered)

        titles = auth.fetch_title_history(session)
        self.assertEqual(len(titles), 1)
        self.assertEqual(titles[0].name, "Demo Title")
        self.assertEqual(titles[0].scid, "11111111-2222-3333-4444-555555555555")

        redacted = redact_headers({"Authorization": "XBL3.0 x=secret", "Signature": "abc123", "Accept": "application/json"})
        self.assertEqual(redacted["Authorization"], "[REDACTED]")
        self.assertIn("REDACTED", redacted["Signature"])
        self.assertEqual(redacted["Accept"], "application/json")

    def test_write_confirmation_and_lock_always_releases(self) -> None:
        recorded: list[tuple[str, str]] = []

        def fake_transport(method: str, url: str, _headers: dict[str, str], _body: bytes | None, _timeout: float) -> HttpResponseData:
            recorded.append((method, url))
            if url.endswith("/lock") and method == "PUT":
                return HttpResponseData(200, {"etag": '"lock-1"'}, b"")
            if url.endswith("/lock") and method == "DELETE":
                return HttpResponseData(200, {}, b"")
            if method == "PUT":
                return HttpResponseData(403, {}, b"forbidden")
            return HttpResponseData(200, {}, b"data")

        session = XboxSession(
            xsts_token="tok",
            uhs="uhs",
            xuid="2533274790395904",
        )
        client = ConnectedStorageClient(session, transport=fake_transport)
        scid = "11111111-2222-3333-4444-555555555555"

        with self.assertRaises(WriteConfirmationError):
            client.request_storage("PUT", scid, "containers/slot1", body=b"abc")
        with self.assertRaises(WriteConfirmationError):
            client.request_storage("DELETE", scid, "containers/slot1")

        with self.assertRaises(RuntimeError):
            with client.lock(scid, confirm_write=True) as etag:
                self.assertEqual(etag, '"lock-1"')
                resp = client.request_storage("PUT", scid, "containers/slot1", body=b"abc", confirm_write=True)
                self.assertEqual(resp.status, 403)
                self.assertIn("403", resp.diagnosis)
                raise RuntimeError("boom inside lock")

        # Confirm DELETE /lock ran in finally despite the exception
        self.assertEqual(recorded[0][0], "PUT")
        self.assertTrue(recorded[0][1].endswith("/lock"))
        self.assertEqual(recorded[-1][0], "DELETE")
        self.assertTrue(recorded[-1][1].endswith("/lock"))

    def test_auto_pull_three_step_and_traversal_filter(self) -> None:
        calls: list[tuple[str, str]] = []
        saved: list[tuple[str, str, bytes]] = []

        def fake_save(xuid: str, scid: str, method: str, subpath: str, payload: bytes, status: int | None) -> dict[str, object]:
            saved.append((method, subpath, payload))
            return {"id": f"id-{len(saved)}", "subpath": subpath, "sizeBytes": len(payload)}

        def fake_transport(method: str, url: str, _headers: dict[str, str], _body: bytes | None, _timeout: float) -> HttpResponseData:
            calls.append((method, url))
            if url.endswith("/scids/11111111-2222-3333-4444-555555555555"):
                return _json_response(
                    200,
                    {
                        "blobs": [
                            {"fileName": "SaveSlot1"},
                            {"fileName": "../escape"},
                            {"fileName": "lock"},
                        ]
                    },
                )
            if url.endswith("/SaveSlot1"):
                return _json_response(
                    200,
                    {"atoms": {"slot": "atom-abc-123", "bad": "../../secret"}},
                )
            if url.endswith("/atom-abc-123"):
                return HttpResponseData(200, {"content-type": "application/octet-stream"}, b"SAVE_BYTES")
            raise AssertionError(f"Unexpected URL: {url}")

        session = XboxSession(xsts_token="tok", uhs="uhs", xuid="2533274790395904")
        client = ConnectedStorageClient(session, transport=fake_transport)
        report = auto_pull_saves(client, "11111111-2222-3333-4444-555555555555", save_callback=fake_save)

        # Strictly GET-only, never touched /lock, never followed traversal paths
        self.assertTrue(all(m == "GET" for m, _ in calls))
        self.assertFalse(any("escape" in u or "secret" in u or u.endswith("/lock") for _, u in calls))
        self.assertEqual(report["overallStatus"], "success")
        self.assertEqual(report["containersDiscovered"], 1)
        self.assertEqual(report["atomsDiscovered"], 1)
        self.assertEqual(report["filesDownloaded"], 3)
        self.assertEqual(saved[-1][1], "atom-abc-123")
        self.assertEqual(saved[-1][2], b"SAVE_BYTES")

        xml_entries = extract_discovered_entries(
            b"<containers><name>ProfileData</name><name>../bad</name></containers>",
            "application/xml",
            "containers",
        )
        self.assertEqual(xml_entries, ["ProfileData"])

    def test_auto_pull_forbidden_and_zip_bundle(self) -> None:
        def fake_transport(_m: str, _u: str, _h: dict[str, str], _b: bytes | None, _t: float) -> HttpResponseData:
            return HttpResponseData(403, {"content-type": "application/json"}, b'{"error":"denied"}')

        session = XboxSession(xsts_token="tok", uhs="uhs", xuid="2533274790395904")
        client = ConnectedStorageClient(session, transport=fake_transport)
        report = auto_pull_saves(client, "11111111-2222-3333-4444-555555555555")
        self.assertEqual(report["overallStatus"], "forbidden")
        self.assertEqual(report["filesDownloaded"], 0)
        self.assertIn("403", report["summaryMessage"])

        archive_bytes = build_store_zip([("manifest.json", b"{}"), ("../evil/save.bin", b"PAYLOAD")])
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
            names = zf.namelist()
            self.assertIn("manifest.json", names)
            self.assertIn("evil/save.bin", names)
            self.assertEqual(zf.read("evil/save.bin"), b"PAYLOAD")


if __name__ == "__main__":
    unittest.main()
