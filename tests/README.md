# Tests

Run from repository root: `PYTHONPATH=src python3 -m unittest discover -s tests -v`.
Fixtures are temporary. HTTP integration uses an ephemeral loopback listener only; systemd queries and permission denial are mocked. No customer or production data. Real systemd, shared hosting and independent security review remain release gates.
