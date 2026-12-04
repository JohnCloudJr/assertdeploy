# Architecture and requirements

Status: development candidate; public release not approved.

Linux-first Python 3.10+ CLI; standard-library runtime; no mandatory external service, AI, cloud account, daemon or privileged access. Explicitly invoked verification. Reports go to stdout only. No installer, remediation, arbitrary shell execution, credential collection or telemetry.

The core parses a strict JSON contract before checks, performs descriptor-relative file verification (including O_PATH pinning and observed-change detection), aggregates FAIL > UNVERIFIED > PASS, and renders terminal/JSON/Markdown. Exit 0 PASS, 1 FAIL, 2 invalid input or execution error, 3 UNVERIFIED. Optional operational checks are explicit and HTTP/service checks additionally require CLI opt-in. The [contract reference](CONTRACT.md) defines field semantics, constraints and limitations.

Verification is point-in-time, not proof of security, code correctness, provenance, rollback success, or future availability. An attacker controlling verifier, contract or host can undermine evidence. No claims of attestation or complete coverage. Linux race and symlink protections require further independent review before release. No production tests are implied by synthetic results.
