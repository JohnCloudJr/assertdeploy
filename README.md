# DeployProof CLI

**Don't trust the deployment. Verify it.**

Independent, deterministic deployment verification for human and AI-assisted software delivery. Linux-first; MIT licensed; standard-library runtime. No AI, required cloud account, telemetry, or automatic remediation.

**Status:** private development candidate (`0.1.0.dev0`), not a public release.

## Try a synthetic deployment

From the repository root on Linux with Python 3.10 or newer:

```sh
PYTHONPATH=src python3 -m deployproof verify examples/contract.json --root examples/fixture
PYTHONPATH=src python3 -m deployproof verify examples/contract.json --root examples/fixture --format json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Reports go to stdout. Exit 0 = PASS; 1 = FAIL; 2 = invalid input or execution error; 3 = UNVERIFIED. Only the first means every requested check passed. Optional HTTP and systemd service checks require separate explicit flags. See [contract reference](docs/CONTRACT.md) for fields, limits, and trust assumptions.

Do not treat a passing report as proof of safety, authenticity, completeness, or recovery. The operator must independently trust the expected contract and select an authorized, quiescent deployment root. No code is executed from the target. The tool does not change file contents or start/stop services; normal reads may update access times and authorized HTTP GETs may produce server-side effects.

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

Maintained by JohnCloudJr, with belix.ai attribution.
