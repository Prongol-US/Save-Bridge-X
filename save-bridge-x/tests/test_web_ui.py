"""Offline tests for the local loopback desktop app server (save_bridge_x.web_ui)."""

from __future__ import annotations

import json
import threading
import unittest
from urllib import error as urlerror
from urllib import request as urlrequest

from save_bridge_x.web_ui import STATIC_DIR, create_server


class WebUiServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_server(port=0, static_dir=STATIC_DIR)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_serves_bundled_workbench_html(self) -> None:
        with urlrequest.urlopen(f"{self.base_url}/") as resp:
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("Connected Storage Workbench", html)

    def test_session_init_and_auth_guard(self) -> None:
        # Protected route rejects missing token
        with self.assertRaises(urlerror.HTTPError) as ctx:
            urlrequest.urlopen(f"{self.base_url}/api/backups")
        self.assertEqual(ctx.exception.code, 401)

        # Init session returns 64-hex token and summary
        req = urlrequest.Request(f"{self.base_url}/api/session/init", method="POST", data=b"{}")
        with urlrequest.urlopen(req) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        token = payload["sessionToken"]
        self.assertEqual(len(token), 64)
        self.assertTrue(payload["summary"]["sessionActive"])

        # Authenticated request succeeds
        auth_req = urlrequest.Request(
            f"{self.base_url}/api/backups",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urlrequest.urlopen(auth_req) as resp:
            backups = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertIn("backups", backups)

    def test_static_path_traversal_does_not_leak_files(self) -> None:
        with urlrequest.urlopen(f"{self.base_url}/../../pyproject.toml") as resp:
            body = resp.read().decode("utf-8")
            self.assertNotIn("[build-system]", body)
            self.assertIn("Connected Storage Workbench", body)

    def test_auto_pull_and_bundle_auth_guards(self) -> None:
        for route in ("/api/storage/auto-pull", "/api/storage/auto-pull-batch", "/api/backups/bundle"):
            req = urlrequest.Request(f"{self.base_url}{route}", method="POST", data=b"{}")
            with self.assertRaises(urlerror.HTTPError) as ctx:
                urlrequest.urlopen(req)
            self.assertEqual(ctx.exception.code, 401)

    def test_windows_bridge_and_import_auth_guards(self) -> None:
        with self.assertRaises(urlerror.HTTPError) as ctx_get:
            urlrequest.urlopen(f"{self.base_url}/api/windows/xbox-status")
        self.assertEqual(ctx_get.exception.code, 401)

        for route in ("/api/auth/windows-wam", "/api/auth/import-xbl"):
            req = urlrequest.Request(f"{self.base_url}{route}", method="POST", data=b"{}")
            with self.assertRaises(urlerror.HTTPError) as ctx:
                urlrequest.urlopen(req)
            self.assertEqual(ctx.exception.code, 401)

    def test_keys_packer_and_auto_push_auth_guards(self) -> None:
        with self.assertRaises(urlerror.HTTPError) as ctx_get:
            urlrequest.urlopen(f"{self.base_url}/api/keys/status")
        self.assertEqual(ctx_get.exception.code, 401)

        for route in ("/api/keys/import", "/api/keys/fetch", "/api/packer/unpack", "/api/packer/repack", "/api/storage/auto-push"):
            req = urlrequest.Request(f"{self.base_url}{route}", method="POST", data=b"{}")
            with self.assertRaises(urlerror.HTTPError) as ctx:
                urlrequest.urlopen(req)
            self.assertEqual(ctx.exception.code, 401)


if __name__ == "__main__":
    unittest.main()
