# DeployProof CLI

**Don't trust the deployment. Verify it.**

DeployProof is an independent, deterministic deployment verifier for human and AI-assisted software delivery. It is intended for Linux operators, developers and small teams using manual or automated deployments.

**Status:** private development; v0.1.0 planned. No working verifier or release is available yet.

The planned CLI evaluates an operator-approved deployment contract against a target directory and selected runtime checks. It reports PASS, FAIL or UNVERIFIED without installing, repairing or rolling back software. No AI service, telemetry or root access is required for supported user-level checks.

See [architecture](docs/ARCHITECTURE.md), [roadmap](docs/ROADMAP.md), [contributing](CONTRIBUTING.md), and [security](SECURITY.md).

MIT license. Maintained by JohnCloudJr, with belix.ai attribution.
