# Snidget Lab — shared release coordinator and customer downloads

This public repository is the shared control plane and public download feed for Snidget Lab products. Product releases use distinct product-scoped tags; clients must select their own product, never the global latest release.

## HEAT3 release destinations

- The private product repository stores source, internal provenance and private buyer/seller archives.
- This public repository stores reviewed coordinator tooling, opaque authorization events and only approved customer packages and public metadata.
- No separate public feed or third private archive repository is required for HEAT3.

The approved buyer update destination is `https://github.com/Snidget-lab/releases/releases/`. Production remains blocked during the confidential-execution migration. No private source, private identifiers, credentials, seller packages or internal evidence should be submitted to public Actions, issues, commits, releases, artifacts or caches.

The active authorization workflow accepts only an opaque random request ID and the purpose (sign or publish). It performs no signing or publication. The previous private-input workflows are non-executable reference files under `tools/release/reference-workflows/`; do not dispatch or copy them into the active workflow directory. The private executor must independently verify authorization and all source, archive and trust checks before any release.

See [the current release route](docs/production-release-route.md) for the approved target contract and migration HOLD. Historical routes are retired, not operating instructions.
