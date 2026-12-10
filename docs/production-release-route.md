# HEAT3 release route — current migration contract

**Status: HOLD. No production signing, archive upload, or publication is authorized.**

This is the sole current route document. Prior routes, including separate public feeds and a third private archive repository, are **RETIRED / NOT AUTHORIZED**. Historical workflow definitions under `tools/release/reference-workflows/` are inert references for regression tests, not deployment instructions. Do not copy them into the active workflow directory or configure their credentials. Older documentation remains in Git history; its existence does not authorize any historical operation.

## Approved destinations and confidentiality

The private product repository holds the source, secret-free candidate builds, private buyer/seller archives, trust configuration, request registry, and internal evidence. This shared public repository holds reviewed coordinator tooling, opaque authorization events, and approved customer-only downloads. No third repository or separate buyer feed is required. The buyer destination is exactly `https://github.com/Snidget-lab/releases/releases/`. Keep internal lineage, seller packages, archive IDs, signing material, private API responses, logs, artifacts and cache contents out of the public control plane.

## Required sequence (target architecture, not an enabled runbook)

1. Independently admit the exact current private source main commit, merged PR and eligible CI. The source workflow must contain no legacy signing or publisher jobs, run without signing credentials, and build an exact unsigned candidate only after required gates. The actual workflow/toolchain must be independently pinned by the private trusted worker.
2. On the qualified private worker, validate exact artifact bytes and approved product/version, destination and trust configuration. Register a bounded opaque signing request privately. Only its random request ID and purpose may enter the public authorization workflow.
3. Verify an independent, purpose-specific protected approval against the exact coordinator main commit and current governance. Record durable claim and intent before any privileged effect. Keep production credentials outside public CI and ordinary source builds.
4. Sign and compose the buyer and seller packages privately. Form a private archive and signed index, persist exact archive identity and digest. An uncertain effect requires reconciliation, never automatic retry.
5. Register a separate publication request for exactly the completed archive and approved public projection. Verify a separate protected approval, immutable identity and product-scoped publication order. The public writer must receive only the approved buyer projection, not private archive authority or seller bytes.
6. Verify remote tag and assets against the approved immutable identity; record internal evidence privately. Public provenance contains only customer-facing product/version/platform and asset names, sizes and digests. Never select a release by global latest.

## Mandatory gates before any live operation

- Independently reviewed exact candidates, complete CI and cross-repository interoperability evidence.
- Effective public main ruleset with strict required CI, independent review, protected product tags, and distinct main-only sign/publish environments with no administrative bypass and no self-approval.
- Real approval API qualification and independently controlled, isolated private execution with narrowly scoped credentials. No public signing or private archive credentials.
- Mandatory private request, claim, intent, policy and archive identity binding at privileged boundaries; secure staging, crash/recovery and product-level publication serialization.
- Confidentiality review of actual installer contents and remaining historical exposure. Known-marker screening is supplementary, not proof of no secrets.
- Explicit authorization of production after all preceding evidence is accepted.

The live preflight remains fail-closed. The composition wrapper rejects nonfixture signing, the private archive uploader permits only local verification or explicit fake-origin mock transport, and the buyer publisher rejects nonfixture network modes. The public fixture writer is now a separate public-projection-only script, with exact five-file inventory and no private source or archive descriptor fields. Its mock requests use only the fake public API and synthetic writer token; the calling fixture clears private-read and fixture signing-seed environment values before invoking it. This is interface separation and a fixture scope check, not process or OS credential isolation. These are migration interlocks, not a production executor. Fixture-only CI uses synthetic keys, local packages and mocked publication, not real production approvals. The reserved fixture Product ID cannot enter production composition or archive/publish paths.

Do not dispatch authorization as a production action, provision secrets, sign, create releases, or mutate tags during HOLD. A successful fixture test is not permission to release. Exact private evidence belongs only in the private product repository.
