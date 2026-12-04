import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from assertdeploy import core


def sha(data):
    return hashlib.sha256(data).hexdigest()


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "target"
        self.root.mkdir()
        (self.root / "app.txt").write_bytes(b"hello\n")
        (self.root / "config.txt").write_bytes(b"protected\n")
        self.contract = {"schema_version": 1, "release_id": "demo-1",
                         "expected_files": {"app.txt": sha(b"hello\n")},
                         "protected_files": {"config.txt": sha(b"protected\n")},
                         "absent_paths": ["old.txt"]}

    def evaluate(self):
        return core.verify(str(self.root), *core.parse(json.dumps(self.contract).encode()))

    def cli(self, fmt="json"):
        path = self.base / "contract.json"
        path.write_text(json.dumps(self.contract))
        return subprocess.run([sys.executable, "-m", "assertdeploy", "verify", str(path),
                               "--root", str(self.root), "--format", fmt],
                              capture_output=True, text=True, timeout=10)

    def test_pass_and_no_content_change(self):
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()}
        self.assertEqual(self.evaluate()["status"], "PASS")
        self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()})

    def test_hash_mismatch(self):
        (self.root / "app.txt").write_bytes(b"changed")
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_protected_mismatch(self):
        (self.root / "config.txt").write_bytes(b"changed")
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_missing_file(self):
        (self.root / "app.txt").unlink()
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_forbidden_path(self):
        (self.root / "old.txt").mkdir()
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_absent_nested(self):
        self.contract["absent_paths"] = ["missing/old.txt"]
        self.assertEqual(self.evaluate()["status"], "PASS")

    def test_forbidden_dangling_symlink(self):
        (self.root / "old.txt").symlink_to("missing")
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_symlink_file(self):
        outside = self.base / "outside"
        outside.write_bytes(b"hello\n")
        (self.root / "app.txt").unlink()
        (self.root / "app.txt").symlink_to(outside)
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_symlink_directory(self):
        (self.root / "link").symlink_to(self.base, target_is_directory=True)
        self.contract["absent_paths"] = ["link/nonexistent"]
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_fifo(self):
        (self.root / "app.txt").unlink()
        os.mkfifo(self.root / "app.txt")
        self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_budget(self):
        with patch.object(core, "MAX_FILE", 1):
            self.assertEqual(self.evaluate()["status"], "UNVERIFIED")

    def test_permission_failure(self):
        with patch.object(core, "regular", side_effect=PermissionError()):
            self.assertEqual(self.evaluate()["status"], "UNVERIFIED")

    @unittest.skipIf(os.geteuid() == 0, "requires an unprivileged user")
    def test_real_permission_denial(self):
        path = self.root / "app.txt"
        path.chmod(0)
        try:
            self.assertEqual(self.evaluate()["status"], "UNVERIFIED")
        finally:
            path.chmod(0o600)

    def test_failure_dominates_unverified(self):
        (self.root / "old.txt").touch()
        with patch.object(core, "MAX_FILE", 1):
            self.assertEqual(self.evaluate()["status"], "FAIL")

    def test_root_symlink_rejected(self):
        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(core.Unsafe):
            core.verify(str(link), *core.parse(json.dumps(self.contract).encode()))

    def test_root_slash_rejected(self):
        with self.assertRaises(core.Invalid):
            core.verify("/", *core.parse(json.dumps(self.contract).encode()))

    def test_contract_rejections(self):
        changes = [{"schema_version": True}, {"schema_version": 2}, {"extra": 1},
                   {"release_id": "x\n"}, {"expected_files": {"../x": "0"*64}},
                   {"expected_files": {"/x": "0"*64}}, {"expected_files": {"x": "bad"}},
                   {"expected_files": {"x//y": "0"*64}}, {"absent_paths": ["app.txt"]},
                   {"absent_paths": ["a", "a/b"]}, {"absent_paths": ["a", "a"]},
                   {"expected_files": [], "protected_files": {}}, {"absent_paths": "old.txt"},
                   {"expected_files": {}, "protected_files": {}, "absent_paths": []}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(core.Invalid):
                core.parse(json.dumps(dict(self.contract, **change)).encode())

    def test_duplicate_json(self):
        with self.assertRaises(core.Invalid):
            core.parse(b'{"schema_version":1,"schema_version":1}')

    def test_contract_size(self):
        with self.assertRaises(core.Invalid):
            core.parse(b" " * (core.MAX_CONTRACT + 1))

    def test_cli_states(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "PASS")
        self.assertIn("RESULT: PASS", self.cli("terminal").stdout)
        self.assertIn("Result: **PASS**", self.cli("markdown").stdout)
        (self.root / "app.txt").unlink()
        self.assertEqual(self.cli().returncode, 1)
        self.contract["schema_version"] = 2
        self.assertEqual(self.cli().returncode, 2)

    def test_cli_unverified_exit(self):
        with (self.root / "app.txt").open("wb") as stream:
            stream.truncate(core.MAX_FILE + 1)
        self.assertEqual(self.cli().returncode, 3)

    def test_determinism(self):
        self.assertEqual(self.evaluate(), self.evaluate())

    def test_contract_fifo_rejected(self):
        path = self.base / "pipe"
        os.mkfifo(path)
        with self.assertRaises(core.Unsafe):
            core.load_contract(str(path))

    def test_unstable_read(self):
        real_read = os.read
        changed = False
        def mutate(fd, n):
            nonlocal changed
            data = real_read(fd, n)
            if not changed:
                (self.root / "app.txt").write_bytes(b"different")
                changed = True
            return data
        with patch.object(core.os, "read", side_effect=mutate):
            self.assertEqual(self.evaluate()["status"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
