# Snidget Lab — release coordinator

This repository is the public **release-control plane** for Snidget Lab products. It contains coordinator workflows, release tooling and operational documentation. It is **not** a customer download feed.

## HEAT3 release destinations

HEAT3 keeps three separate roles:

1. `Snidget-lab/releases` — public coordinator only. Do not upload buyer packages or create customer-facing product tags here.
2. `Snidget-lab/private-releases` — private staging archive for signed buyer and seller bundles. It is not the root of trust.
3. A separate public buyer-only repository — customer packages, signed update manifests and permitted public documentation only.

The buyer-only repository must be explicitly approved and configured through `HEAT3_BUYER_FEED_REPOSITORY` and `HEAT3_BUYER_FEED_URL`. Until then, production preflight fails closed and no buyer package is signed or published. Do not treat this repository's GitHub Releases page as a product update channel.

## Release controls

The coordinator independently verifies the exact source-main commit, its merged PR and fresh independent approval, canonical source CI, candidate artifact identity and digest, protected coordinator ruleset, production environment approvals, signed private archive inventory and the configured buyer destination.

The source and private staging repositories remain private. Their lack of native branch protection on the current GitHub plan is handled through explicit compensating controls; those controls are not represented as equivalent to branch protection.

The current implementation, configuration requirements and exact remaining owner decisions are documented in [the HEAT3 production release route](docs/production-release-route.md).
