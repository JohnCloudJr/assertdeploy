"""Strict contract parsing, descriptor-relative checks, and reporting."""
import argparse
import errno
import hashlib
import json
import http.client
import os
import re
import stat
import sys
import subprocess
from urllib.parse import urlsplit
from contextlib import contextmanager

MAX_CONTRACT = 1024 * 1024
MAX_CHECKS = 1000
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
PATH_RE = re.compile(r"[A-Za-z0-9._/-]+")
ID_RE = re.compile(r"[A-Za-z0-9._-]{1,80}")
HASH_RE = re.compile(r"[0-9a-f]{64}")


class Invalid(ValueError):
    """Invalid contract or invocation."""


class Unsafe(ValueError):
    """Unsafe filesystem object."""


class Unstable(ValueError):
    """Evidence could not be established."""


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid("duplicate JSON key")
        result[key] = value
    return result


def relative(value):
    if (not isinstance(value, str) or len(value) > 1024
            or not PATH_RE.fullmatch(value)
            or any(p in ("", ".", "..") or len(p) > 255 for p in value.split("/"))
            or len(value.split("/")) > 32):
        raise Invalid("invalid relative path")
    return value


def parse(raw):
    if len(raw) > MAX_CONTRACT:
        raise Invalid("contract exceeds limit")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Invalid("invalid JSON contract") from exc
    keys = {"schema_version", "release_id", "expected_files", "protected_files", "absent_paths"}
    optional = {"permissions", "inventory", "backup_files", "http_checks", "service_checks"}
    if (not isinstance(obj, dict) or not keys <= set(obj) <= keys | optional
            or type(obj["schema_version"]) is not int or obj["schema_version"] != 1
            or not isinstance(obj["release_id"], str) or not ID_RE.fullmatch(obj["release_id"])):
        raise Invalid("invalid contract fields or version")
    checks = []
    for kind in ("expected_files", "protected_files", "backup_files"):
        group = obj.get(kind, {})
        if not isinstance(group, dict):
            raise Invalid("file checks must be objects")
        for path, digest in group.items():
            if not isinstance(digest, str) or not HASH_RE.fullmatch(digest):
                raise Invalid("invalid SHA-256 digest")
            checks.append((kind, relative(path), digest))
    if not isinstance(obj["absent_paths"], list):
        raise Invalid("absent_paths must be an array")
    checks.extend(("absent_paths", relative(p), None) for p in obj["absent_paths"])
    if len(checks) > MAX_CHECKS:
        raise Invalid("invalid check count")
    paths = sorted(p for _, p, _ in checks)
    seen = set()
    for path in paths:
        parts = path.split("/")
        if path in seen or any("/".join(parts[:i]) in seen for i in range(1, len(parts))):
            raise Invalid("duplicate or overlapping paths")
        seen.add(path)
    for kind in ("permissions", "inventory", "http_checks", "service_checks"):
        group = obj.get(kind, {})
        if not isinstance(group, dict):
            raise Invalid("operational checks must be objects")
        if kind in ("http_checks", "service_checks") and len(group) > 20:
            raise Invalid("too many runtime checks")
        for name, value in group.items():
            if kind == "permissions":
                relative(name)
                if not isinstance(value, str) or not re.fullmatch(r"[0-7]{4}", value):
                    raise Invalid("invalid permission mode")
            elif kind == "inventory":
                if name != ".":
                    relative(name)
                if (not isinstance(value, list) or len(value) > MAX_CHECKS
                        or any("/" in relative(v) for v in value)
                        or len(set(value)) != len(value)):
                    raise Invalid("invalid inventory entries")
                value = sorted(value)
            elif kind == "http_checks":
                try:
                    u = urlsplit(name)
                    if (len(name) > 1024 or not re.fullmatch(r"[A-Za-z0-9.:/\[\]_-]+", name)
                            or u.scheme not in ("http", "https") or not u.hostname
                            or not re.fullmatch(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::[0-9]{1,5})?", u.netloc)
                            or u.username is not None or u.password is not None
                            or u.query or u.fragment or u.port == 0
                            or not 100 <= (value if type(value) is int else 0) <= 599):
                        raise Invalid("invalid HTTP check")
                except ValueError as exc:
                    raise Invalid("invalid HTTP check") from exc
            else:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,200}\.service", name) or value != "active":
                    raise Invalid("invalid service check")
            if kind in ("permissions", "inventory") and any(name == a or name.startswith(a + "/") for a in obj["absent_paths"]):
                raise Invalid("conflicting absent path")
            checks.append((kind, name, value))
    if not 0 < len(checks) <= MAX_CHECKS:
        raise Invalid("invalid total check count")
    return obj["release_id"], sorted(checks, key=lambda c: (c[0], c[1]))


def signature(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


@contextmanager
def directory(parent, parts):
    fd = os.dup(parent)
    try:
        for part in parts:
            child = os.open(part, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            if not stat.S_ISDIR(os.fstat(child).st_mode):
                os.close(child)
                raise Unsafe("non-directory or symlink in path")
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def root_fd(path):
    absolute = os.path.abspath(path)
    if absolute == "/" or ".." in path.split("/"):
        raise Invalid("unsafe root")
    anchor = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with directory(anchor, absolute.strip("/").split("/")) as fd:
            yield fd
    finally:
        os.close(anchor)


@contextmanager
def regular(parent, name):
    # O_PATH pins the object without opening a device, pipe, or symlink for IO.
    pinned = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        initial = os.fstat(pinned)
        if not stat.S_ISREG(initial.st_mode):
            raise Unsafe("not a regular file")
        fd = os.open(f"/proc/self/fd/{pinned}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if signature(os.fstat(fd)) != signature(initial):
                raise Unstable("file changed before read")
            yield fd, initial
            if (signature(os.fstat(fd)) != signature(initial)
                    or signature(os.stat(name, dir_fd=parent, follow_symlinks=False)) != signature(initial)):
                raise Unstable("file changed during read")
        finally:
            os.close(fd)
    finally:
        os.close(pinned)


def load_contract(path):
    parent, name = os.path.split(os.path.abspath(path))
    # Root directory is allowed for the contract location, not the target root.
    anchor = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with directory(anchor, [p for p in parent.split("/") if p]) as d:
            with regular(d, name) as (fd, info):
                if info.st_size > MAX_CONTRACT:
                    raise Invalid("contract exceeds limit")
                with os.fdopen(os.dup(fd), "rb") as stream:
                    raw = stream.read(MAX_CONTRACT + 1)
        return parse(raw)
    finally:
        os.close(anchor)


def check(root, kind, path, expected, budget):
    parts = path.split("/")
    try:
        with directory(root, parts[:-1]) as parent:
            if kind == "absent_paths":
                os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                return "FAIL", "forbidden path exists"
            with regular(parent, parts[-1]) as (fd, info):
                if info.st_size > MAX_FILE or info.st_size > budget[0]:
                    raise Unstable("read budget exceeded")
                digest = hashlib.sha256()
                count = 0
                while True:
                    block = os.read(fd, min(65536, MAX_FILE - count + 1, budget[0] + 1))
                    if not block:
                        break
                    count += len(block)
                    budget[0] -= len(block)
                    if count > MAX_FILE or budget[0] < 0:
                        raise Unstable("read budget exceeded")
                    digest.update(block)
                if count != info.st_size:
                    raise Unstable("file size changed")
            # Reopen the parent from the root to detect observed path replacement.
            with directory(root, parts[:-1]) as current:
                if (os.fstat(parent).st_dev, os.fstat(parent).st_ino) != (os.fstat(current).st_dev, os.fstat(current).st_ino):
                    raise Unstable("parent changed")
                if signature(os.stat(parts[-1], dir_fd=current, follow_symlinks=False)) != signature(info):
                    raise Unstable("file changed after read")
            return ("PASS", "hash matched") if digest.hexdigest() == expected else ("FAIL", "hash mismatch")
    except FileNotFoundError:
        return ("PASS", "path absent") if kind == "absent_paths" else ("FAIL", "expected path missing")
    except Unsafe:
        return "FAIL", "unsafe path or file type"
    except Unstable as exc:
        return "UNVERIFIED", str(exc)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return "FAIL", "unsafe path or file type"
        return "UNVERIFIED", "filesystem access error"


def operational(root, kind, path, expected, allow_http, allow_services):
    if kind == "http_checks":
        if not allow_http:
            return "UNVERIFIED", "HTTP checks not authorized"
        connection = None
        try:
            url = urlsplit(path)
            cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
            connection = cls(url.hostname, url.port, timeout=3)
            connection.request("GET", url.path or "/", headers={"Connection": "close"})
            response = connection.getresponse()
            return ("PASS", "HTTP status matched") if response.status == expected else ("FAIL", "HTTP status mismatch")
        except (OSError, http.client.HTTPException, ValueError):
            return "UNVERIFIED", "HTTP request error"
        finally:
            if connection is not None:
                connection.close()
    if kind == "service_checks":
        if not allow_services:
            return "UNVERIFIED", "service checks not authorized"
        try:
            result = subprocess.run(["/usr/bin/systemctl", "--system", "--no-pager", "is-active", "--", path],
                                    capture_output=True, text=True, timeout=3,
                                    env={"PATH": "/usr/bin:/bin", "LANG": "C", "SYSTEMD_COLORS": "0"})
            state = result.stdout.strip()
            if result.returncode == 0 and state == "active":
                return "PASS", "service active"
            if state in ("inactive", "failed", "activating", "deactivating", "reloading"):
                return "FAIL", "service not active"
            return "UNVERIFIED", "service state unavailable"
        except (OSError, subprocess.SubprocessError, UnicodeError):
            return "UNVERIFIED", "service query error"
    try:
        parts = [] if path == "." else path.split("/")
        if kind == "permissions":
            with directory(root, parts[:-1]) as parent:
                info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise Unsafe("unsafe file type")
                actual = format(stat.S_IMODE(info.st_mode), "04o")
                return ("PASS", "mode matched") if actual == expected else ("FAIL", "mode mismatch")
        with directory(root, parts) as parent:
            fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=parent)
            try:
                initial = signature(os.fstat(fd))
                names = []
                with os.scandir(fd) as entries:
                    for entry in entries:
                        names.append(entry.name)
                        if len(names) > MAX_CHECKS:
                            raise Unstable("inventory limit exceeded")
                if signature(os.fstat(fd)) != initial:
                    raise Unstable("inventory changed")
                with directory(root, parts) as current:
                    if signature(os.fstat(current)) != initial:
                        raise Unstable("inventory path changed")
                return ("PASS", "inventory matched") if sorted(names) == expected else ("FAIL", "inventory mismatch")
            finally:
                os.close(fd)
    except FileNotFoundError:
        return "FAIL", "expected path missing"
    except Unsafe:
        return "FAIL", "unsafe path or file type"
    except Unstable as exc:
        return "UNVERIFIED", str(exc)
    except OSError:
        return "UNVERIFIED", "filesystem access error"


def verify(root, release, checks, allow_http=False, allow_services=False):
    results = []
    budget = [MAX_TOTAL]
    with root_fd(root) as fd:
        for kind, path, expected in checks:
            if kind in ("permissions", "inventory", "http_checks", "service_checks"):
                status, reason = operational(fd, kind, path, expected, allow_http, allow_services)
            else:
                status, reason = check(fd, kind, path, expected, budget)
            results.append(dict(kind=kind, path=path, status=status, reason=reason))
        with root_fd(root) as current:
            if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != (os.fstat(current).st_dev, os.fstat(current).st_ino):
                raise Unstable("target root changed")
    overall = next(s for s in ("FAIL", "UNVERIFIED", "PASS") if any(r["status"] == s for r in results))
    return dict(report_version=1, release_id=release, status=overall, checks=results)


def render(report, fmt):
    if fmt == "json":
        return json.dumps(report, indent=2, sort_keys=True)
    if fmt == "markdown":
        lines = [f"# AssertDeploy: {report['release_id']}", "", f"Result: **{report['status']}**", "", "| Check | Path | Result | Reason |", "|---|---|---|---|"]
        lines.extend(f"| {r['kind']} | `{r['path']}` | {r['status']} | {r['reason']} |" for r in report["checks"])
        return "\n".join(lines)
    return "\n".join([f"AssertDeploy: {report['release_id']}", *[f"{r['status']:10} {r['kind']} {r['path']}: {r['reason']}" for r in report["checks"]], f"RESULT: {report['status']}"])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Independent read-only deployment verification (Linux)")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("verify")
    cmd.add_argument("contract")
    cmd.add_argument("--root", required=True)
    cmd.add_argument("--format", choices=("terminal", "json", "markdown"), default="terminal")
    cmd.add_argument("--allow-http-checks", action="store_true")
    cmd.add_argument("--allow-service-checks", action="store_true")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("ERROR: Linux required", file=sys.stderr)
        return 2
    try:
        release, checks = load_contract(args.contract)
        report = verify(args.root, release, checks, args.allow_http_checks, args.allow_service_checks)
        print(render(report, args.format))
        return {"PASS": 0, "FAIL": 1, "UNVERIFIED": 3}[report["status"]]
    except (Invalid, Unsafe, Unstable, OSError, ValueError):
        print("ERROR: invalid input, unsafe root, or inaccessible evidence", file=sys.stderr)
        return 2
