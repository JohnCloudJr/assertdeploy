# Architecture and requirements (stage 1)

Status: design baseline; not implemented.

## Scope
Linux-first Python 3.10+ CLI; standard-library runtime; no required external service, AI, cloud account, daemon or privileged access. Explicitly invoked, read-only checks of operator-selected targets. Reports go to stdout by default; optional output is an explicit operator-selected path outside the verified tree. No remediation, installer, arbitrary command execution, credential collection or telemetry.

## Contract v1 (proposed)
Strict JSON object with schema_version, release_id, expected_files (relative paths and SHA-256), protected_files (independent pre-deployment hashes), absent_paths, optional explicitly scoped inventory, and later optional HTTP/service checks. Reject duplicate JSON keys, unknown fields, invalid hashes, absolute paths, traversal, conflicting expectations and unsafe roots. Expected values come from a separately trusted source; a manifest supplied by the deployer is not independent proof. No automatic baseline generation in verify mode.

## Components
- contract parser: validate entire input before checks
- filesystem verifier: confined regular-file reads; reject symlinks and special files; detect unstable reads; bounded resource usage
- result aggregator: FAIL dominates UNVERIFIED dominates PASS; empty contracts invalid
- renderers: terminal, JSON, Markdown; sanitize control characters; no file contents or secrets
- CLI: exit 0 PASS, 1 FAIL, 2 invalid input or execution error, 3 UNVERIFIED; never report PASS for skipped required checks
- later runtime adapters: explicit bounded HTTP GET checks without redirects by default, and narrowly scoped read-only service status; no shell strings or implicit network calls

## Trust and limits
Verification is point-in-time, not proof of security, code correctness, provenance, rollback success, or future availability. An attacker controlling the verifier, trusted contract or host can undermine evidence. Files outside scope are not covered. Missing expected files and mismatched hashes fail; permission/unstable-read errors are unverified. Backup existence is not recoverability. No claims of cryptographic attestation or complete coverage. Linux race and symlink protections require negative tests before release.
