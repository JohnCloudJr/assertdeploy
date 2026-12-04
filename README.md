# AssertDeploy

![AssertDeploy logo](docs/assets/AssertDeploy-logo.webp)

**Don't trust the deployment. Verify it.**

Independent, deterministic deployment verification for human and AI-assisted software delivery. Linux-first; MIT licensed; standard-library runtime. No AI, required cloud account, telemetry, or automatic remediation.

**Version:** `0.1.0` — initial experimental release candidate. Independently review the verification contract and use only on authorized systems. This project has not undergone an independent third-party security audit.

## Local installation (trusted source checkout)

Use an isolated Python environment with Python 3.10+ on Linux. Build/install from the trusted checkout; no runtime dependencies are required. The build backend may require setuptools and wheel. Do not install a same-named package from a public registry unless its provenance has been verified.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/assertdeploy --help
```

To uninstall: `.venv/bin/python -m pip uninstall assertdeploy`. On shared hosting where venv/pip is unavailable, use the source invocation below with an explicitly supported Python executable (e.g. an existing provider-supplied alternate Python). Do not change the system Python.

## Try a synthetic deployment

From the repository root on Linux with Python 3.10 or newer:

```sh
PYTHONPATH=src python3 -m assertdeploy verify examples/contract.json --root examples/fixture
PYTHONPATH=src python3 -m assertdeploy verify examples/contract.json --root examples/fixture --format json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Reports go to stdout. Exit 0 = PASS; 1 = FAIL; 2 = invalid input or execution error; 3 = UNVERIFIED. Only the first means every requested check passed. Optional HTTP and systemd service checks require separate explicit flags. See [contract reference](docs/CONTRACT.md) for fields, limits, and trust assumptions. See [validation and limitations](docs/VALIDATION.md) for the scope of testing.

Do not treat a passing report as proof of safety, authenticity, completeness, or recovery. The operator must independently trust the expected contract and select an authorized, quiescent deployment root. No code is executed from the target. The tool does not change file contents or start/stop services; normal reads may update access times and authorized HTTP GETs may produce server-side effects.

[Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

Maintained by JohnCloudJr, with belix.ai attribution.
