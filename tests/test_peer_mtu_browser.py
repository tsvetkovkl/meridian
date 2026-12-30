"""Local browser admission, standalone HTTP security and bounded mutation confirmation."""

from __future__ import annotations

import html
import http.client
import json
import threading
import time
import unittest
from urllib.parse import urlencode

from meridian.peer_mtu_browser import Direction, LocalMtuHttpServer, MtuBrowserSession, MtuRefused, Review, trusted_panel_origin


class Backend:
    def __init__(self):
        self.applied = []
        self.approved = []
        self.timeout = 3

    def inventory(self):
        return [("a", "<unsafe>"), ("b", "exit")], ["saved"]

    def observe(self, direction, *, probe):
        return f"observed {direction} {probe}"

    def review(self, direction, action):
        return Review(direction, action, None, "base", "review", "<review>")

    def apply(self, review, confirm):
        self.applied.append(review)
        self.approved.append(confirm("RETIRE" if review.action == "remove" else "COMMIT", self.timeout))
        return "finished"


class TestMtuBrowser(unittest.TestCase):
    def setUp(self):
        self.backend = Backend()
        self.session = MtuBrowserSession(self.backend)
        self.server = LocalMtuHttpServer(self.session, "https://panel.example/secret/")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.session.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method="GET", fields=None, *, path=None, origin=True, host=None, destination="iframe", site="same-origin"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            headers = {"Host": host or self.server.authority, "Sec-Fetch-Dest": destination,
                       "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": site}
            if origin:
                headers["Origin"] = f"http://{self.server.authority}" if origin is True else origin
            body = None
            if fields is not None:
                body = urlencode(fields)
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, path or self.server.path, body, headers)
            response = conn.getresponse()
            return response.status, response.read().decode(), dict(response.headers)
        finally:
            conn.close()

    def wait(self, condition):
        deadline = time.monotonic() + 3
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert condition()

    def preview(self, action="add"):
        assert self.request("POST", {"action": action, "source": "a", "peer": "b", "mtu": "1450"})[0] == 303
        self.wait(lambda: not self.session.running)
        assert self.session.reviewed is not None
        return self.session.review_token

    def test_loopback_secret_origin_no_cache_and_no_get_mutation(self):
        assert self.server.server_address[0] == "127.0.0.1"
        status, page, headers = self.request()
        assert status == 200 and "&lt;unsafe&gt;" in page and "<unsafe>" not in page
        assert headers["Cache-Control"] == "no-store"
        assert "frame-ancestors https://panel.example;" in headers["Content-Security-Policy"]
        assert "X-Frame-Options" not in headers
        assert headers["Referrer-Policy"] == "same-origin"
        assert self.request(destination="document")[0] == 404
        assert self.request("POST", {"action": "add"}, site="cross-site")[0] == 403
        assert self.request(path="/")[0] == 404
        assert self.request(host="evil.example")[0] == 404
        for origin in (False, "http://evil.example"):
            assert self.request("POST", {"action": "add"}, origin=origin)[0] == 403
        assert not self.backend.applied and not self.session.running

    def test_frame_origin_rejects_credentials_and_non_https(self):
        assert trusted_panel_origin("https://PANEL.example:443/secret/") == "https://panel.example"
        assert trusted_panel_origin("https://[::1]:8443/secret/") == "https://[::1]:8443"
        for value in ("http://panel.example/", "https://user@panel.example/", "https://panel.example;evil/"):
            with self.assertRaises(MtuRefused):
                trusted_panel_origin(value)

    def test_two_distinct_one_time_confirmations_and_busy_gate(self):
        token = self.preview()
        assert "&lt;review&gt;" in self.request()[1]
        assert self.request("POST", {"action": "apply", "token": token, "word": "yes"})[0] == 409
        assert not self.backend.applied
        assert self.request("POST", {"action": "apply", "token": token, "word": "APPLY"})[0] == 303
        self.wait(lambda: self.session.prompt is not None)
        prompt = self.session.prompt
        assert self.request("POST", {"action": "apply", "token": token, "word": "APPLY"})[0] == 409
        assert self.request("POST", {"action": "answer", "token": token, "word": "COMMIT"})[0] == 409
        assert self.request("POST", {"action": "answer", "token": prompt.token, "word": "RETIRE"})[0] == 409
        assert self.request("POST", {"action": "answer", "token": prompt.token, "word": "COMMIT"})[0] == 303
        self.wait(lambda: not self.session.running)
        assert self.backend.approved == [True]
        assert self.request("POST", {"action": "answer", "token": prompt.token, "word": "COMMIT"})[0] == 409

    def test_decline_and_expiry(self):
        token = self.preview("remove")
        assert self.request("POST", {"action": "apply", "token": token, "word": "APPLY"})[0] == 303
        self.wait(lambda: self.session.prompt is not None)
        prompt = self.session.prompt
        assert prompt.word == "RETIRE"
        assert self.request("POST", {"action": "answer", "token": prompt.token, "word": "CANCEL"})[0] == 303
        self.wait(lambda: not self.session.running)
        assert self.backend.approved == [False]
        self.backend.timeout = 0.05
        token = self.preview()
        assert self.request("POST", {"action": "apply", "token": token, "word": "APPLY"})[0] == 303
        self.wait(lambda: not self.session.running)
        assert self.backend.approved == [False, False]

    def test_close_declines_waiting_prompt_and_stale_review_is_refused(self):
        token = self.preview()
        self.session.review_deadline = time.monotonic() - 1
        assert self.request("POST", {"action": "apply", "token": token, "word": "APPLY"})[0] == 409
        token = self.preview()
        assert self.request("POST", {"action": "apply", "token": token, "word": "APPLY"})[0] == 303
        self.wait(lambda: self.session.prompt is not None)
        self.session.close()
        assert self.backend.approved == [False]

    def test_only_saved_distinct_peers_and_supported_mtu(self):
        for source, peer, mtu in (("foreign", "b", "1450"), ("a", "a", "1450"), ("a", "b", "1501")):
            assert self.request("POST", {"action": "probe", "source": source, "peer": peer, "mtu": mtu})[0] == 409
        assert not self.session.running

    def test_direction_list_has_only_distinct_pairs_and_preserves_selection(self):
        def option(source, peer):
            return f'<option value="{html.escape(json.dumps([source, peer]))}"'
        page = self.request()[1]
        assert 'name="direction"' in page
        assert option("a", "b") + " selected>" in page
        assert option("b", "a") + ">" in page
        assert option("a", "a") not in page and option("b", "b") not in page

        fields = {"action": "status", "direction": json.dumps(["b", "a"]), "mtu": "1420"}
        assert self.request("POST", fields)[0] == 303
        self.wait(lambda: not self.session.running)
        page = self.request()[1]
        assert option("b", "a") + " selected>" in page
        assert 'name="mtu" value="1420"' in page
        assert "observed" in page
        assert self.session.direction == Direction("b", "a", 1420)

        fields["action"] = "add"
        assert self.request("POST", fields)[0] == 303
        self.wait(lambda: not self.session.running)
        assert self.session.reviewed.direction == Direction("b", "a", 1420)
        assert option("b", "a") + " selected>" in self.request()[1]
        assert not self.backend.applied

    def test_bad_direction_keeps_full_form_and_does_not_apply(self):
        fields = {"action": "probe", "direction": json.dumps(["a", "a"]), "mtu": "1450"}
        status, page, headers = self.request("POST", fields)
        assert status == 409
        assert 'role="alert"' in page and "разными серверами" in page
        assert 'name="direction"' in page and "Результат" in page
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        for invalid in ("not-json", '["a", 42]', '["a", "foreign"]'):
            fields["direction"] = invalid
            status, page, _ = self.request("POST", fields)
            assert status == 409 and 'name="direction"' in page
        fields["direction"] = json.dumps(["a", "b"])
        fields["source"] = "a"
        assert self.request("POST", fields)[0] == 409
        assert not self.session.running and not self.backend.applied

    def test_single_server_has_no_action_form(self):
        with self.session.lock:
            self.session.servers = [("a", "only server")]
        page = self.request()[1]
        assert "как минимум два сервера" in page
        assert 'name="direction"' not in page
