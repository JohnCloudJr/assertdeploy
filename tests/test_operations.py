import http.server
import json
import os
from pathlib import Path
import subprocess
import threading
import unittest
from unittest.mock import patch

from assertdeploy import core
import test_core
from test_core import sha


class OperationalTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_core.VerifyTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.temp.cleanup)
        self.root = self.fixture.root
        self.contract = self.fixture.contract

    def evaluate(self, **kwargs):
        return core.verify(str(self.root), *core.parse(json.dumps(self.contract).encode()), **kwargs)

    def test_permissions(self):
        os.chmod(self.root / "app.txt", 0o640)
        self.contract["permissions"] = {"app.txt": "0640"}
        self.assertEqual(self.evaluate()["status"], "PASS")
        self.contract["permissions"]["app.txt"] = "0600"
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_permission_symlink(self):
        (self.root / "link").symlink_to("app.txt")
        self.contract["permissions"] = {"link": "0644"}
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_inventory(self):
        self.contract["inventory"] = {".": ["config.txt", "app.txt"]}
        self.assertEqual(self.evaluate()["status"], "PASS")
        (self.root / "extra").touch()
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_inventory_not_recursive(self):
        (self.root / "dir").mkdir()
        (self.root / "dir" / "extra").touch()
        self.contract["inventory"] = {".": ["app.txt", "config.txt", "dir"]}
        self.assertEqual(self.evaluate()["status"], "PASS")
        self.contract["inventory"]["dir"] = []
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_backup_hash(self):
        (self.root / "backup").write_bytes(b"example")
        self.contract["backup_files"] = {"backup": sha(b"example")}
        self.assertEqual(self.evaluate()["status"], "PASS")
        (self.root / "backup").unlink()
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_runtime_disabled(self):
        self.contract["http_checks"] = {"http://127.0.0.1:1/": 200}
        self.contract["service_checks"] = {"example.service": "active"}
        with patch.object(core.http.client, "HTTPConnection") as http, patch.object(core.subprocess, "run") as service:
            self.assertEqual(self.evaluate()["status"], "UNVERIFIED")
            http.assert_not_called()
            service.assert_not_called()

    def test_service_states(self):
        self.contract["service_checks"] = {"example.service": "active"}
        for status, code, expected in [("active\n", 0, "PASS"), ("inactive\n", 3, "FAIL"), ("", 1, "UNVERIFIED"), ("active\n", 1, "UNVERIFIED")]:
            with self.subTest(status=status, code=code), patch.object(core.subprocess, "run", return_value=subprocess.CompletedProcess([], code, status, "")) as run:
                self.assertEqual(self.evaluate(allow_services=True)["status"], expected)
                self.assertEqual(run.call_args.args[0][-2:], ["--", "example.service"])

    def test_service_timeout(self):
        self.contract["service_checks"] = {"example.service": "active"}
        with patch.object(core.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 3)):
            self.assertEqual(self.evaluate(allow_services=True)["status"], "UNVERIFIED")

    def test_http_no_redirect(self):
        seen = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                else:
                    self.send_response(200)
                self.end_headers()
            def log_message(self, *args):
                pass
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}"
                self.contract["http_checks"] = {url + "/ok": 200}
                self.assertEqual(self.evaluate(allow_http=True)["status"], "PASS")
                self.contract["http_checks"] = {url + "/redirect": 200}
                self.assertEqual(self.evaluate(allow_http=True)["status"], "FAIL")
                self.assertEqual(seen, ["/ok", "/redirect"])
            finally:
                server.shutdown()
                worker.join(timeout=3)

    def test_http_authority_validation(self):
        for url in ("http://localhost:/", "http://[::1]:/", "http://[::1]suffix/",
                    "http://[::1]suffix:8080/", "http://localhost:000080/",
                    "http://localhost:65536/", "http://localhost:0/"):
            with self.subTest(url=url), self.assertRaises(core.Invalid):
                core.parse(json.dumps(dict(self.contract, http_checks={url: 200})).encode())
        for url in ("http://localhost/", "http://localhost:8080/", "http://[::1]:8080/",
                    "https://example.test/health"):
            with self.subTest(url=url):
                core.parse(json.dumps(dict(self.contract, http_checks={url: 200})).encode())

    def test_operational_validation(self):
        changes = [{"permissions": {"app.txt": "9999"}}, {"inventory": {".": ["../x"]}},
                   {"inventory": {".": ["a", "a"]}}, {"http_checks": {"file:///tmp/x": 200}},
                   {"http_checks": {"http://user:secret@host/": 200}},
                   {"http_checks": {"http://host/?token=secret": 200}},
                   {"http_checks": {"http://host/": True}}, {"service_checks": {"--help": "active"}},
                   {"permissions": {"old.txt": "0644"}}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(core.Invalid):
                core.parse(json.dumps(dict(self.contract, **change)).encode())
