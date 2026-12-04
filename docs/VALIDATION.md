# Validation and limitations

AssertDeploy 0.1.0 is an experimental Linux-first deployment verifier. It is not a security scanner, a sandbox, a deployment orchestrator, or proof of application correctness.

## Verified development baseline

The verification engine and regression suite are unchanged from development commit `ff4cf571a748e880dff9419512bfc204628fdd6c` (0.1.0.dev1). This baseline passed:

| Environment | Scope | Result |
|---|---|---|
| GitHub Actions | Linux, Python 3.10 and 3.13 matrix configured | Push and PR workflows successful |
| Conventional Linux host | Python 3.12.3, unprivileged, synthetic fixtures and live systemd state query | 35/35 tests; fixture and systemd checks passed |
| Shared Linux hosting | Python 3.11.18, unprivileged, synthetic fixtures | 35/35 tests; fixture check passed; live systemd intentionally omitted |

Host results are maintainer-provided terminal evidence, not independent third-party testing. Neither test accessed production application files. The 0.1.0 preparation changes version identifiers, package metadata, and documentation only; these prior host results are evidence for the unchanged engine and tests, not exact-artifact host certification of 0.1.0.

## Security and operational limits

- Obtain the contract independently of the deployment under test. A compromised contract or host can invalidate evidence.
- The filesystem checks reduce common path and symlink risks; they are not an atomic snapshot or a sandbox. Use an authorized, quiescent tree. Normal reads may change access times.
- HTTP and service checks are opt-in. A status match is not application correctness; an HTTP GET can have server-side effects. Network and filesystem operations are not subject to a universal wall-clock bound.
- A backup hash match proves only a byte comparison, not recoverability. Inventory covers only explicitly specified direct children.
- The report may include sensitive path or endpoint metadata. Review before sharing.
- No independent third-party security audit or production qualification has been performed.

## Reproduce

From the checkout root on supported Linux, run as a normal user:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m assertdeploy verify examples/contract.json --root examples/fixture
```

See [contract reference](CONTRACT.md) for limits and exit semantics. Treat any FAIL, UNVERIFIED or ERROR as non-passing.
