# Contract v1 (development candidate)

Required JSON keys: `schema_version` (integer 1), `release_id` (1–80 ASCII letters, digits, dots, hyphens, underscores), `expected_files` and `protected_files` (objects mapping relative paths to lowercase 64-character SHA-256 hashes), `absent_paths` (array of relative paths). Empty groups are allowed; at least one check is required. Duplicate JSON keys, unknown fields, repeated or overlapping hash/absence paths and invalid types are rejected before verification.

Optional object keys:

- `backup_files`: path-to-hash mapping, same rules as expected files. Verifies only artifact bytes, not recoverability.
- `permissions`: relative path to exact four-digit octal mode string, e.g. `0640`; regular files or directories only. Does not inspect ACLs, ownership, or effective permissions.
- `inventory`: directory path (or `.` for root) to exact list of direct child names. Not recursive; specify each directory explicitly. Names only, not contents or types; use separate hash checks for files.
- `http_checks`: URL to exact integer HTTP status. Requires `--allow-http-checks`; HTTP(S) GET only, no redirect following, proxies, credentials, query, fragment or body inspection. HTTPS uses Python's default certificate verification. Only simple ASCII URLs are accepted. A matching status is not application correctness. Use authorized endpoints only; GETs can trigger server behavior.
- `service_checks`: explicit systemd `.service` unit name to string `active`. Requires `--allow-service-checks`; invokes fixed `/usr/bin/systemctl --system --no-pager is-active -- UNIT`, no shell, timeout 3 seconds, sanitized environment. Missing/unknown manager evidence is UNVERIFIED. No restart or enable operations.

Runtime checks not explicitly authorized are UNVERIFIED, not skipped as PASS. A FAIL overrides UNVERIFIED. An invalid or inaccessible root or contract exits 2. Report formats: terminal, JSON, Markdown. No file contents, actual digests or raw exception messages are reported; path and URL metadata can still be sensitive.

Limits: 1 MiB contract, 1,000 total checks, 1,024-character relative paths (ASCII letters, digits, slash, dot, underscore, hyphen; no empty, dot or parent components; maximum 32 segments), 64 MiB per file, 512 MiB total hash reads, 1,000 children per inventory scope, 20 HTTP and 20 service checks. HTTP socket operations have a 3-second timeout; DNS and underlying filesystem operations are not hard wall-clock bounded. Linux `/proc/self/fd` and O_PATH required. The target root cannot be `/` or traversed through symlinks. Use stdout redirection only to a path outside the verified tree.

Trust boundary: independently obtain expected hashes before deployment; do not derive the expected contract from the deployment under test. Verify a quiescent, authorized tree. Descriptor-relative lookups, pinned regular files, and observed-change checks reduce pathname races but cannot guarantee an atomic snapshot or defeat a hostile host, concurrent directory moves, mount changes, hard links or a compromised verifier. Not a sandbox. Normal reads may alter access times. No claim of signatures, attestation, exhaustive coverage, or rollback success. Unlisted files are not checked unless covered by explicit inventory checks.
