"""Offline unit tests for save_bridge_x.windows_xbox_bridge."""

from __future__ import annotations

import sys
import unittest

from save_bridge_x.windows_xbox_bridge import (
    detect_windows_xbox_environment,
    parse_xbl_authorization_header,
    request_windows_wam_token,
)
from save_bridge_x.xbox_client import XboxClientError


class WindowsXboxBridgeTests(unittest.TestCase):
    def test_parse_xbl_header_accepts_valid_and_rejects_bad_input(self) -> None:
        uhs, tok = parse_xbl_authorization_header("XBL3.0 x=1234567890;eyJhbGciOiJIUzI1NiJ9.payload.sig")
        self.assertEqual(uhs, "1234567890")
        self.assertTrue(tok.startswith("eyJ"))

        uhs2, tok2 = parse_xbl_authorization_header("abcdef1234;token_value_1234567890")
        self.assertEqual(uhs2, "abcdef1234")
        self.assertEqual(tok2, "token_value_1234567890")

        for bad in ("", "Bearer abc", "XBL3.0 x=uhs;short", "XBL3.0 x=uhs;valid_token_123456789\r\nX-Bad: 1"):
            with self.assertRaises(XboxClientError):
                parse_xbl_authorization_header(bad)

    def test_detect_environment_returns_structured_summary(self) -> None:
        env = detect_windows_xbox_environment()
        data = env.to_dict()
        self.assertIn("isWindows", data)
        self.assertIn("xboxAppInstalled", data)
        self.assertIn("gamingServicesRunning", data)
        self.assertIn("localWgsCount", data)
        if sys.platform != "win32":
            self.assertFalse(env.is_windows)
            self.assertFalse(env.wam_available)
            with self.assertRaises(XboxClientError):
                request_windows_wam_token("test-client-id")


if __name__ == "__main__":
    unittest.main()
