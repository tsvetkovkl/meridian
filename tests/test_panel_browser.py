"""Local browser handoff is one-use, loopback-only and independent of the SSH tunnel."""

from __future__ import annotations

import http.client
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from meridian.panel_browser import BrowserHandoff, launch_browser, open_admin_browser

TARGET = "https://panel.example.test/private-path/"
PROXY = "http://127.0.0.1:50759"


class TestPanelBrowser(unittest.TestCase):
    def test_handoff_is_exact_and_single_use(self) -> None:
        with BrowserHandoff(TARGET) as handoff:
            self.assertEqual(handoff.server_address[0], "127.0.0.1")
            self.assertNotIn("private-path", handoff.url)
            worker = threading.Thread(target=handoff.serve_forever, daemon=True)
            worker.start()
            try:
                def request(path: str, *, host: str | None = None) -> tuple[int, str | None, str | None]:
                    with_connection = http.client.HTTPConnection("127.0.0.1", handoff.server_address[1], timeout=3)
                    try:
                        headers = {"Host": host} if host else {}
                        with_connection.request("GET", path, headers=headers)
                        response = with_connection.getresponse()
                        response.read()
                        return response.status, response.getheader("Location"), response.getheader("Cache-Control")
                    finally:
                        with_connection.close()

                self.assertEqual(request("/wrong"), (404, None, "no-store"))
                self.assertEqual(request(handoff.path, host="other.example.test"), (404, None, "no-store"))
                self.assertFalse(handoff.used.is_set())
                self.assertEqual(request(handoff.path), (302, TARGET, "no-store"))
                self.assertTrue(handoff.used.wait(1))
                self.assertEqual(request(handoff.path), (404, None, "no-store"))
            finally:
                handoff.shutdown()
                worker.join(timeout=2)

    def test_setup_token_is_not_sent_to_browser_handoff(self) -> None:
        with self.assertRaises(ValueError):
            BrowserHandoff(TARGET + "#setup=example-token")

    def test_wsl_launch_uses_new_profile_and_current_proxy(self) -> None:
        with (
            patch("meridian.panel_browser.platform.release", return_value="WSL2-microsoft"),
            patch("meridian.panel_browser.shutil.which", return_value="/mnt/c/powershell.exe"),
            patch("meridian.panel_browser.subprocess.run") as run,
        ):
            launch_browser(PROXY, "http://127.0.0.1:33781/one-shot")
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "/mnt/c/powershell.exe")
        self.assertIn("--proxy-server=http://127.0.0.1:50759", argv[-1])
        self.assertIn("--user-data-dir=", argv[-1])
        self.assertIn("NewGuid()", argv[-1])
        self.assertIn("--inprivate", argv[-1])
        self.assertIn("http://127.0.0.1:33781/one-shot", argv[-1])
        self.assertNotIn(TARGET, argv[-1])

    def test_open_waits_for_handoff(self) -> None:
        def browser(_proxy: str, url: str) -> None:
            parsed = urlsplit(url)
            connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=3)
            try:
                connection.request("GET", parsed.path)
                self.assertEqual(connection.getresponse().getheader("Location"), TARGET)
            finally:
                connection.close()

        with patch("meridian.panel_browser.launch_browser", side_effect=browser):
            self.assertTrue(open_admin_browser(TARGET, PROXY, timeout=1))

    def test_launch_failure_and_timeout_allow_manual_access(self) -> None:
        with patch("meridian.panel_browser.launch_browser", side_effect=OSError("no browser")):
            self.assertFalse(open_admin_browser(TARGET, PROXY, timeout=0))
        with patch("meridian.panel_browser.launch_browser"):
            self.assertFalse(open_admin_browser(TARGET, PROXY, timeout=0))


    def test_mtu_pairing_is_carried_only_by_single_use_fragment(self) -> None:
        code = "12345/" + "A" * 43

        def browser(_proxy: str, url: str) -> None:
            self.assertNotIn(code, url)
            self.assertNotIn(TARGET, url)
            parsed = urlsplit(url)
            with_connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=3)
            try:
                with_connection.request("GET", parsed.path)
                response = with_connection.getresponse()
                self.assertEqual(response.getheader("Location"), TARGET + "#mtu-connect=" + code)
                response.read()
                with_connection.request("GET", parsed.path)
                self.assertEqual(with_connection.getresponse().status, 404)
            finally:
                with_connection.close()

        with patch("meridian.panel_browser.launch_browser", side_effect=browser):
            self.assertTrue(open_admin_browser(TARGET, PROXY, timeout=1, mtu_code=code))

    def test_invalid_mtu_pairing_codes_are_rejected(self) -> None:
        for code in ("0/" + "A" * 43, "65536/" + "A" * 43, "1/short", "1/" + "A" * 43 + "#setup=x"):
            with self.assertRaises(ValueError):
                BrowserHandoff(TARGET, mtu_code=code)
