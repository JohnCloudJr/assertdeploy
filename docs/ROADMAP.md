# Roadmap and release gates

1. Stage 1: repository baseline, design and governance; no executable product.
2. Stage 2: strict contract parser, bounded filesystem checks, aggregation, CLI, terminal/JSON/Markdown reporting, synthetic examples and automated tests.
3. Stage 3: explicit runtime checks (HTTP and service status), scoped inventory, permissions and backup artifact checks; distinguish recovery evidence from recovery testing.
4. Stage 4: adversarial tests (traversal, symlinks, special files, invalid contracts, permission failures, races, malformed reports), CI, dependency and license review.
5. Stage 5: isolated Linux fixture and authorized non-production traditional-hosting validation. No production changes or customer data.
6. Stage 6: v0.1.0 release only after repeatable passing tests, documented limitations, install/uninstall quickstart, review of public history for secrets/private material, name clearance assessment and explicit maintainer approval. Keep repository private until approval.
7. Stage 7: publish demos and solicit feedback.

Stage 2 acceptance: clean pass, hash mismatch, missing file, changed protected file, forbidden path, unreadable target, malformed input, path escape and empty contract; nonzero exits for anything other than complete PASS. Tests must check the target remains unchanged. Runtime checks may be deferred if not safely implemented.
