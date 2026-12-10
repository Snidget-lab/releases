# HEAT3 production release route

> **Public control-plane retirement:** the three legacy private-input workflow definitions are now preserved only in `tools/release/reference-workflows/` and are not registered Actions workflows. Historical paths and claims below describe prior candidates, not current live capabilities. Only the opaque authorization workflow and credential-free CI are active in this candidate. No production dispatch, signing, or publishing is authorized.

> **Migration HOLD — 2026-12-10:** the approved target is a private product repository for private releases and a shared public coordinator/release feed for buyer downloads. The historical separate-feed/archive design below is not authorization for live production. The legacy live preflight is disabled until the replacement privacy boundary, route, approvals and tests are reviewed. Public metadata must be constructed from a buyer-only allowlist; full internal evidence must never be copied into public releases. Public workflow inputs, logs, artifacts and caches must also be treated as public. Do not dispatch production workflows during migration.

> **Current no-Team production policy — 2026-12-09**
>
> This section supersedes earlier assumptions below wherever they conflict.
> GitHub Team is not a prerequisite, and neither source nor private archive
> repository will be made public.
>
> - `Snidget-lab/releases` is the public **coordinator only**. It must never
>   receive buyer packages or buyer tags.
> - `Snidget-lab/private-releases` is private staging storage. Its `main`
>   is unprotected on the current plan; it is not the root of trust.
> - `Snidget-lab/heat-toolkit` remains private. Its `main` is also
>   unprotected on the current plan. The coordinator enforces a separate,
>   fail-closed **source release-admission policy**. This is a compensating
>   control, not equivalent to native branch protection.
> - A separate public buyer-only feed must be explicitly approved and
>   configured through `HEAT3_BUYER_FEED_REPOSITORY` and
>   `HEAT3_BUYER_FEED_URL`. No repository is created automatically. The
>   source installer metadata, signed archive index, signer and publisher
>   must all bind to that exact destination. Until then, signing and
>   publication preflight fails closed.
> - The buyer feed must have only the `main` branch and the root files
>   `README.md`, `LICENSE` and `SECURITY.md`. It must contain no source,
>   workflow, seller or coordinator tooling.
>
> ### Source release-admission gate
>
> For each candidate, the coordinator independently verifies that the exact
> 40-character SHA is the current private source `main` HEAD at initial
> preflight, immediately before signing, and immediately before publication.
> GitHub must associate that SHA with a merged PR targeting `main`. That PR
> must have a fresh, non-dismissed `APPROVED` review for its latest head
> commit; the reviewer must be independent of the PR author, source commit
> author/committer, merge actor and workflow initiator. Missing or inconclusive
> identity, review or timestamp evidence rejects the candidate.
>
> The exact SHA must have the canonical source push workflow on `main`
> completed successfully, all six required source jobs green, and
> `release-candidate-build` green. Source signing and buyer publishing jobs
> must remain skipped. The candidate artifact ID, name, SHA-256 digest,
> workflow run ID, attempt and source SHA must match the exact verified run.
> A direct push without a merged PR is ineligible.
>
> The coordinator's own `main` remains natively protected. Its ruleset must
> require PR review and the strict required status check
> `Test coordinator release tooling on Windows`. The
> `production-sign` and `production-publish` environments each list at
> least two eligible reviewer identities, require one independent approval
> per deployment, prevent self-review, disable administrator bypass and
> restrict deployments to `main`. The source-read App needs
> `actions:read`, `contents:read` and `pull-requests:read`.
>
> Archive index schema 4 binds the buyer repository and canonical release
> URL. The private archive remains private staging: every downloaded bundle
> is checked against the signed index and SHA-256 digests; upload is followed
> by exact asset read-back; the full remote archive inventory is rechecked
> immediately before buyer publication. The publisher downloads only the
> buyer bundle, never seller bytes, and writes only to the configured buyer
> feed. The private archive and source `main` protection flags are not
> prerequisites.
>
> **Current operational blockers:** the owner-approved buyer feed repository
> and URL; a second independent reviewer identity; the coordinator main
> required-status-check configuration; source-read App PR-read permission and
> its environment-scoped credentials in `source-read`, `production-sign`
> and `production-publish`; and production trust/signing inputs. These are
> configuration gates, not reasons to purchase GitHub Team. No production
> signing or publication has occurred.
>
> ---

## Selected boundary

The owner selected a public release coordinator and a separate private seller
archive.

- Public coordinator: `Snidget-lab/releases`. It contains coordinator tooling and
  release-control workflows only; it is not a buyer download feed.
- Private archive: `Snidget-lab/private-releases`. It is private staging storage;
  its unprotected `main` is not a root of trust. Seller files must never be
  attached to a public release or a public Actions artifact.
- Source: `Snidget-lab/heat-toolkit` remains private. Release inputs must pass the coordinator's exact-SHA, merged-PR, fresh
  independent-review and exact-CI release-admission gate; source branch
  protection is unavailable on the current plan.
- Windows release runner: Blacksmith Windows, as selected by the owner.
- Approval: the signing and buyer-publication transitions use separate
  protected environments. Both require at least two distinct configured
  reviewer identities, prevent self-review, forbid administrator bypass, and
  permit deployments only from `main`. GitHub accepts one configured reviewer
  per environment approval; it does not require two approvals. The workflow
  still needs to record and check that the approving reviewer is independent
  of the release operator.

## Intended job boundaries

1. The public coordinator's read-only preflight verifies the canonical coordinator
   ruleset, required status check, protected environments, exact source commit,
   merged-PR review evidence, exact CI, candidate artifact and separate buyer
   feed binding. It does not require source branch protection. It does not build, sign, or publish. Its source-read App
   private key is environment-scoped: preflight uses `source-read`, while the
   post-approval signing recheck uses `production-sign` and the final pre-publication recheck uses `production-publish`; it is never a repository or
   caller-passed reusable-workflow secret.
2. A secret-free builder was added by commit
   `7241a4f3ad3d4695860eb7da7d55b0367c0c8ab0` in source draft
   [PR #154](https://github.com/Snidget-lab/heat-toolkit/pull/154), currently
   at head `feb556a165dd2d33c510069857356a96014dc172`. The PR is not merged and
   the job has not run on `main`. It is gated to a push on `main`, all
   six required source checks, and the non-secret
   `HEAT3_PRIVATE_CANDIDATE_BUILD_ENABLED=true` repository variable. It
   builds unsigned production-profile buyer, update-helper and seller EXEs
   using public repository variables, scans for the development-license
   sentinel, writes a SHA-256/size inventory, and uploads a seven-day private
   source-repository Actions artifact. It receives no signing key/password,
   private archive token, or public release token. It does not create MSI/ZIP
   bundles or signed provenance. No production candidate artifact exists yet.
3. After source eligibility passes and the protected `production-sign`
   approval is granted, a fresh Blacksmith Windows signer checks out only the
   public coordinator. It downloads the exact private source artifact with a
   source-read-only token, verifies its run/SHA/digests, and runs only
   coordinator-owned signing and packaging code. It never checks out or
   executes source-controlled scripts while signing keys are available.
4. The signer writes the buyer and seller bundles to an unpublished draft in
   `Snidget-lab/private-releases` with an App token scoped only to that
   private repository. The build job receives neither signing keys nor archive
   write authority.
5. A separate job waits for `production-publish` approval, reads only the
   buyer bundle and signed index from the private archive, verifies their
   identities and digests, then publishes only the exact product-scoped buyer
   assets to the separately configured buyer-only repository using a destination-scoped
   write token. `Snidget-lab/releases` is never the buyer destination.

Missing checks, approvals, trust inputs, artifacts, unexpected files, or
mismatched identities stop the run before publication. No job creates a public
development, fixture-only, or license-disabled build. Seller files never enter
public Actions artifacts or public releases.

The public coordinator preflight dispatch now requires an explicit full
lowercase source SHA. It never silently selects whichever `main` happens to be
current when the workflow starts. The source gate requires that SHA to be
contained in private `main`, with an exact successful push run of
`.github/workflows/rust.yml`, all six required checks and
`release-candidate-build` to succeed, and the source signer and publisher jobs
to remain skipped. It requires exactly one non-expired SHA-named candidate
artifact attached to that same run and verifies the artifact's GitHub digest.
The source-read-only App token is limited to `actions:read`, `contents:read`
and `pull-requests:read`;
the coordinator downloads by artifact ID, repository, and source run ID before
any production environment approval. The `source-read` environment is limited
to branch `main`, has administrator bypass disabled, and requires no approval.
The private key must be stored as an environment secret in both `source-read`
and `production-sign` so preflight and post-approval revalidation can mint
separate short-lived read-only App tokens. It must not be stored as a repository
secret or passed through `workflow_call`. `assert-private-candidate-artifact.ps1`
then checks the allowlisted buyer/seller binaries and index, Product ID, source
SHA/ref/run/attempt, production feature sets, sizes, and SHA-256 values without
executing any downloaded content. The index is limited to 1 MiB, the total
candidate to 1 GiB, each executable to 512 MiB, and every EXE must be an x64
PE32+ image. Its expected Product ID comes from the
public coordinator variable `HEAT3_OFFLINE_EXPECTED_PRODUCT_ID`; a missing or
mismatched value fails closed. The protected signing workflow is still a later
step and is not part of this preflight.

The same read-only preflight is also callable through `workflow_call` with the
same required explicit source SHA. It exposes the exact coordinator/source
SHAs, source run ID and attempt, artifact ID/name/GitHub digest, candidate
index digest, Product ID, and buyer/seller versions as workflow outputs. A
future caller must use those outputs as immutable inputs to a fresh signing
job and repeat artifact download and validation after environment approval;
the outputs do not grant signing or archive permissions.

The coordinator now contains `tools/release/heat3-artifact-sign`, which signs
and verifies the source-compatible `.integrity` sidecar for one protected
buyer or seller PE. It checks the protected build marker, product/version,
canonical keyring fingerprint, key ID, full executable digest, and refuses to
replace an existing sidecar. The signing seed is accepted only from a named
environment variable and is zeroized in memory. This CLI does not establish
trust in the fingerprint supplied by its caller; the protected workflow must
compare that value with an independently approved coordinator setting and bind
the input to the exact source run/artifact above. This sidecar is not
Authenticode and does not sign MSI/ZIP packages. A credential-free Windows CI
workflow is configured to exercise the CLI with random test keys and synthetic
buyer and seller PE fixtures. Local Rust 1.90 checks pass, and exact PR run
[48199397558](https://github.com/Snidget-lab/releases/actions/runs/48199397558)
passed on coordinator commit `9cd3a3ac634ce40061a85b8659920a191911ca58`.
Production signing, packaging, and archive upload remain separate gates.

Coordinator-owned WiX package layout now has a credential-free fixture check.
It builds separate buyer and seller MSI files with the pinned WiX 3.14.1
layout, puts the buyer update helper only in the buyer MSI, packages each
application and integrity-sidecar pair into a separate ZIP, then extracts the
MSI payloads with `dark.exe` and compares their exact bytes to the inputs. The
fixture runs locally on Windows and is included in the Blacksmith Windows
tooling job. It uses synthetic bytes and does not sign executables or MSI
files, create a signed update manifest or provenance, or produce an archive
accepted by the private-archive preparer. Those production steps remain gated.
Exact draft PR run [48207834420](https://github.com/Snidget-lab/releases/actions/runs/48207834420)
passed on coordinator commit `9566705bacde6ccfecea6244355b53c40d088916`,
including the Rust signer checks, private archive fixtures, and WiX package
content inspection.

Coordinator tooling now includes `tools/release/sign-authenticode.ps1` and a
Windows SIP/PKCS#7 verifier pinned to an explicit per-product certificate
SHA-256. Signing checks the code-signing EKU, imports the PFX with ephemeral key
storage, refuses existing signatures, and clears the process PFX variables;
verification checks the embedded SHA-256 file digest against the selected
buyer or seller pin without installing a certificate in Trusted Root. The
credential-free test uses temporary random self-signed certificates and a
benign synthetic Windows PE, builds separate buyer/seller MSI and ZIP fixtures,
signs the individual EXE/MSI files, and verifies the EXEs contained in each ZIP.
It also rejects a changed file, mismatched pin, and attempt to overwrite a
signature. The ZIP container itself is not Authenticode-signed. The test removes
its temporary signing certificates and fixture directory. Exact draft PR run
[48216157060](https://github.com/Snidget-lab/releases/actions/runs/48216157060)
passed on coordinator commit `6a4236839c6d281fa4bb037b985db51fcf3dee0e`,
including this new Windows fixture step. The later protected production-sign
workflow now calls this pinned signing path; its synthetic workflow fixtures
passed in run
[48229157740](https://github.com/Snidget-lab/releases/actions/runs/48229157740).
No production key was used. These fixtures do not establish Windows
trusted-publisher reputation; owner-approved production certificate pins and
the remaining source, reviewer, and environment gates are still required.

Archive-index schema 4 records the source run attempt, source artifact ID,
GitHub artifact digest, coordinator commit, source candidate-index digest, and
the exact buyer repository and canonical release URL. Coordinator
provenance identifies a verified source candidate artifact; it does not claim
that the coordinator checked out or built the source tree. The private archive
validator rejects incomplete or malformed lineage before any network request. Exact PR run
[48205212962](https://github.com/Snidget-lab/releases/actions/runs/48205212962)
passed on coordinator commit `ff357b4d1faf8f518ff5be3afbb961d21ebc5fa0`,
including the schema-3 archive preparation, schema-7 provenance checks, and
mocked uploader fixtures on Windows. These fixtures use synthetic package
files and mocked HTTP; they do not prove a live source artifact, production
package signatures, or private repository access.

`.github/workflows/heat3-production-sign.yml` now implements the protected
private signing/staging transition. After `production-sign` approval, a fresh
Blacksmith Windows runner revalidates the exact source run, attempt, artifact
ID, and GitHub digest; builds only coordinator-owned signing tools; composes
and validates separate buyer/seller packages; then uploads the signed bundles
to an unpublished private-archive draft using an archive-scoped token. It has
no public-repository write token, public tag, or buyer publication step. Its
credential-free fixture run
[48229157740](https://github.com/Snidget-lab/releases/actions/runs/48229157740)
passed on coordinator commit `3a06983b8e1c6cdcce2e0bb6687f48702193ad9a`.
The production workflow has not been dispatched with production inputs, so no
production signing or credentialed archive upload has occurred. GitHub's
environment protection prevents the workflow operator from approving their
own job; the actual independent reviewer still needs to be captured in release
evidence.

The live source state is not release-eligible. Source `main` remains unprotected under the current plan at
`4fd1937fa6d04ff39942605d07a2bd439f84c216`; its latest push run
[38173466104](https://github.com/Snidget-lab/heat-toolkit/actions/runs/38173466104)
failed at `rust-client / Check source hygiene`. Draft source PR #153 remains at
`bcd492f67896eb6cee418b56cce9bf45c6f0fa09`; draft PR #154 is at
`feb556a165dd2d33c510069857356a96014dc172` and includes a merge of current
`main`. Exact-head PR run
[48240438174](https://github.com/Snidget-lab/heat-toolkit/actions/runs/48240438174)
passed all six required checks, including `rust-client` source hygiene and
`hostile-input-fuzz`. Its buyer regressions, STEP importer fixtures, unsigned
release guards, and MSI install/upgrade/uninstall smoke passed. The optional
Keygen CE checks were skipped. This green PR run is not a post-merge `main` push run:
the candidate builder, source signer, and publisher were skipped, and no
eligible candidate artifact exists. The eligibility gate rejects current
`main` and the unmerged candidate.
The archive currently has Actions disabled. The coordinator uses a repository-scoped credential for private archive
access; it must not enable an archive workflow or grant the archive token
access to unrelated repositories.

## Private staging bundle contract

`tools/release/prepare-private-archive.ps1` defines the local packaging
boundary for the later Windows signing job. It accepts only flat `dist/buyer`
and `dist/seller` directories and writes two independent ZIP bundles plus an
`archive-index.json`; it performs no network calls. Bundle names include the
HEAT Product ID, semantic version, first 12 source-SHA characters, and Actions
run ID so retry candidates cannot silently overwrite one another. Buyer and
License Manager versions are validated independently; the current manifests
use buyer `2.0.0` and seller `0.1.0`.

The buyer allowlist is one versioned MSI, one dated ZIP, the signed
`update-manifest-v1.json`, `release-provenance.json`, and optional
`SHA256SUMS`. The seller allowlist is its versioned MSI, dated ZIP,
`release-provenance.json`, and optional `SHA256SUMS`; seller staging rejects
the buyer update manifest. Both profiles must have schema-7 provenance for the
same verified source artifact on `refs/heads/main`, matching source run and
artifact identity, exact coordinator SHA and candidate-index digest, canonical
version, Windows x64 target, non-fixture candidate, the owner-approved
license/update/artifact key fingerprints, and matching per-file digest and
size records.
Directory traversal, nested entries, reparse points, unexpected files,
cross-profile content, and checksum mismatches fail closed. Archive-index
schema 4 records both bundle digests and the exact buyer repository/release URL and the exact source/product/version/run
identity, including the source run attempt, source artifact ID, GitHub artifact
digest, coordinator SHA, and candidate-index digest. Its schema-7 provenance
binds the same values to each buyer or seller package. The private uploader
checks those lineage fields before any network call. The production-sign
workflow now passes the exact values from post-approval source revalidation;
its credentialed run remains unexecuted.

`tools/release/publish-private-archive.ps1` now validates the complete handoff
without extraction and can create/resume an unpublished prerelease draft in
the fixed private archive, upload only the buyer bundle, seller bundle, and
index, then verify the remote inventory and SHA-256 read-back. It checks the
repository is still private and targets `main` after upload, and verifies that
the draft still targets `main` and remains unpublished. Error and success logs
do not print the private source run identity or archive tag. Local fixtures and
mocked HTTP contract checks pass; the credentialed transport has not been
exercised. The protected production-sign workflow invokes it only after
live source-eligibility revalidation, package composition, and local archive
validation, using an archive-scoped token. The separate protected buyer
publication workflow is implemented: it reads the signed index and buyer bundle
only, validates them, then publishes the product-scoped buyer allowlist. Its
mocked fixtures pass, but its credentialed run has not been dispatched.

The source-ref and private-candidate-builder changes were introduced by commit
`7241a4f3ad3d4695860eb7da7d55b0367c0c8ab0` in source draft
[PR #154](https://github.com/Snidget-lab/heat-toolkit/pull/154), currently at
head `feb556a165dd2d33c510069857356a96014dc172`. The provenance writer accepts
an exact source SHA/ref, and the buyer publisher accepts either
`refs/heads/main` or the matching legacy version tag. Fixture checks cover both
refs and reject an unprotected branch; the update-proxy environment test now
runs in an isolated test process. This change is not in source `main` yet;
the live eligibility gate must continue to reject the release until the source
PR merges and the exact post-merge `main` CI succeeds. The coordinator-owned signer must bind provenance to the exact validated
source SHA and `refs/heads/main`; it must not execute source-controlled
packaging or signing scripts. The buyer version label remains `vX.Y.Z` without
a source tag.

## Current implementation status

This route is selected, but the coordinator is **not ready to sign or publish**.
The public coordinator changes remain in draft [PR #1](https://github.com/Snidget-lab/releases/pull/1).
Its draft preflight now contains a read-only source artifact download and
inventory verification gate, and the post-approval workflow rechecks that exact
handoff on a fresh runner. The post-approval workflow now contains
coordinator-owned signer builds, buyer/seller composition, private archive
preparation, local archive validation, and an archive-scoped write token for the
fixed private destination. Neither workflow has been run against a real
candidate; the coordinator PR remains draft. There is no public repository
write, public release, or public tag step in this workflow. The source draft contains a gated secret-free candidate builder and a Windows
compile-only production-profile fixture check. The latest source PR head is
`feb556a165dd2d33c510069857356a96014dc172`; it is not merged, and the new
exact-head CI is still pending, so no eligible source artifact exists yet.

Live settings read-back confirms that the public repository has the main and
product-tag rulesets, a `source-read` environment limited to `main` with
administrator bypass disabled, and separate `production-sign` and
`production-publish` environments. The source App private key has not been
configured as an environment secret; no repository-level copy exists. The
private key must be added to `source-read` and `production-sign` before either
preflight or post-approval revalidation can run. Both production environments
require review, block self-review and administrator bypass, and are limited to
`main`. Each currently has only the repository owner as reviewer, who cannot
approve their own run; the coordinator validator requires at least two distinct
reviewer identities; the current settings therefore fail preflight until a
second independent reviewer is added. A separate workflow check must still bind
the actual approval identity to an operator distinct from the signer.

The following owner-approved production inputs also remain unresolved:
- HEAT3 Product ID and matching reviewed public license keyring;
- public whole-artifact verification keys and certificate pins;
- any required update-feed trust inputs;
- production signing material in its protected store.

No production secrets were read or created. No production signing job ran. The
public repository has no production tags or releases. Do not start production
signing or publication until the remaining review, trust, and Windows acceptance
gates are recorded as passed.

## Coordinator update-manifest v1 signer

`tools/release/heat3-update-manifest` now contains an offline coordinator Rust CLI
that signs and verifies a schema-1 buyer update manifest against the exact MSI
bytes, a pinned public update keyring, Product ID, stable version, and
product-scoped GitHub release URL. The signing seed is loaded only from a named
environment variable; the crate has no GitHub client or publication behavior.
Its isolated Windows CI checks format, Clippy, tests, and CLI help, without
production credentials.

The buyer repository is configured separately from the coordinator. The signer
and client policy derive the allowed URL rule from the exact approved buyer
repository; no fixed coordinator URL is accepted.
A synthetic manifest signed by the coordinator crate was accepted by the
source manifest signer and its runtime verifier from source SHA
`be538b81f8a8c18dc664cc9d43dd53c3a2266fff`. This used only a temporary random
fixture key and a synthetic MSI; the fixture files and local Cargo outputs were
removed afterward.

The coordinator composer now invokes this crate after the post-approval
candidate revalidation. There is still no release-eligible source artifact or
owner-approved production update key. No production key was used, and the
protected workflow has not been run; no signing, upload, tag, or release was
performed. Exact-head
Blacksmith PR run [48212307019](https://github.com/Snidget-lab/releases/actions/runs/48212307019)
on `d537c70c854da4ab7dad4ffc010ed3549a525e0f` completed successfully. The
Windows runner passed both Rust crates' formatting, Clippy, and tests, the
manifest CLI help, private archive and mocked uploader fixtures, and WiX
buyer/seller MSI/ZIP inspection. This validates fixture and tool behavior; it
does not execute production signing or publication.

## Offline buyer/seller candidate composer

`tools/release/compose-private-candidate.ps1` now composes an already validated
source candidate into separate buyer and seller staging directories. It checks
the exact candidate index, source run/attempt/artifact identity, Product ID,
license keyring fingerprint, artifact signing keys, update keyring, and pinned
per-product Authenticode inputs before touching package outputs. It signs each
EXE with Authenticode first, adds and verifies whole-file integrity sidecars,
builds isolated MSI/ZIP packages, signs the final buyer MSI bytes into the
product-scoped update manifest, verifies the EXEs extracted from both ZIPs,
then writes schema-7 provenance and exact-file `SHA256SUMS` records. The seller
staging contains no buyer update manifest or buyer Product ID.

The credential-free Windows fixture generates random Ed25519 keys and
self-signed test certificates. Its source candidate is explicitly marked
`fixture_only`; normal candidate validation and private-archive preparation
reject it before any archive output is created. The fixture checks buyer/seller
asset allowlists, manifest verification, provenance, checksums, and that
production validation rejects fixture-only input. It has no network or
publication call. Local Windows execution passed with WiX 3.14.1. Exact PR
Blacksmith run
[48223680056](https://github.com/Snidget-lab/releases/actions/runs/48223680056)
passed on code commit `7992da5c98b650532c07f3ed23b76b6f8c30009`; all Rust,
private-archive, MSI/ZIP, Authenticode, and composer fixture steps succeeded.
No production key, source candidate, release, or signing workflow was used, and
the composer remains fixture-only in local and CI checks. The production
workflow integration is described below and remains undispatched.

## Protected production-sign workflow integration

`.github/workflows/heat3-production-sign.yml` now connects the coordinator
composer and archive tools after the protected `production-sign` approval. It
rechecks the exact source SHA/run/attempt/artifact ID and GitHub digest, verifies
the candidate index/Product ID/versions again, then builds only the two
coordinator-owned signer crates. It never checks out or executes source
repository code. Buyer and seller packages are validated and prepared in
separate directories; the private archive is validated locally before a
distinct GitHub App token is minted for `Snidget-lab/private-releases` with
only `contents:write`. The upload script checks that the destination remains
private and on `main`, creates or resumes only the exact unpublished draft,
rejects conflicting assets, and reads back the complete inventory and hashes.
No seller bytes are uploaded as public Actions artifacts, and the workflow has
no public repository write token or buyer release step.

The dated ZIP name uses the exact successful source workflow run's
timezone-aware `created_at`, normalized to UTC. Preflight exports this date and
post-approval revalidation compares it again, so retries of the same source
run keep the same asset name and can resume the same private draft.

The workflow consumes public configuration through protected environment or
repository variables and protected signing material from the `production-sign`
environment. Required public variables are `HEAT3_OFFLINE_EXPECTED_PRODUCT_ID`,
`HEAT3_OFFLINE_PUBLIC_KEYRING`, `HEAT3_LICENSE_KEYRING_FINGERPRINT`,
`HEAT3_BUYER_ARTIFACT_PUBLIC_KEYS`, `HEAT3_BUYER_ARTIFACT_FINGERPRINT`,
`HEAT3_BUYER_ARTIFACT_KEY_ID`, `HEAT3_SELLER_ARTIFACT_PUBLIC_KEYS`,
`HEAT3_SELLER_ARTIFACT_FINGERPRINT`, `HEAT3_SELLER_ARTIFACT_KEY_ID`,
`HEAT3_UPDATE_PUBLIC_KEYRING`, `HEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT`,
`HEAT3_UPDATE_PRIMARY_KEY_ID`, `HEAT3_CODESIGN_CERT_SHA256`,
`HEAT_LICENSE_MANAGER_CODESIGN_CERT_SHA256`, `HEAT3_SOURCE_READ_APP_CLIENT_ID`,
and `HEAT3_PRIVATE_ARCHIVE_APP_CLIENT_ID`. Required `production-sign` secrets
are `HEAT3_ARTIFACT_SIGNING_SEED`,
`HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED`, `HEAT3_UPDATE_SIGNING_SEED`,
buyer/seller Authenticode PFX and passwords, `HEAT3_SOURCE_READ_APP_PRIVATE_KEY`,
and `HEAT3_PRIVATE_ARCHIVE_APP_PRIVATE_KEY`. The source-read App ID/key must
also be configured in `source-read` for preflight. The source App remains
read-only and scoped to `heat-toolkit`; the archive App is scoped only to
`private-releases` and its token is created after local archive validation;
the buyer-feed App is scoped only to the approved buyer repository. No
production trust values, signing secrets, or App credentials were read,
created, or used in the fixture checks.

Local synthetic checks cover the workflow's step order, secret injection scope,
archive-token scope, UTC retry-date behavior, and cleanup restricted to
run-owned `_temp` children. Exact-head Blacksmith Windows run
[48229157740](https://github.com/Snidget-lab/releases/actions/runs/48229157740)
passed on coordinator commit `3a06983b8e1c6cdcce2e0bb6687f48702193ad9a`;
all Rust, source-eligibility, protected-environment, workflow-contract,
private-archive, MSI/ZIP, Authenticode, and composer fixture steps succeeded.
The workflow has not been dispatched. A release-eligible source `main`
artifact, owner-approved trust values, configured App credentials, and the
independent reviewer gate remain required; public publication stays a
separate later approval.

## Signed private archive index

The private archive now includes `archive-index.sig.json` beside the exact
`archive-index.json` bytes. The coordinator update-manifest signer signs those
bytes under a dedicated archive-index domain and binds the signature to the
Product ID and version. Verification also requires the configured update
keyring, fingerprint, and primary key ID. The private archive uploader checks
this sidecar before any network mutation; the buyer publisher verifies it
again before trusting archive metadata. The index and signature remain in the
private archive and are never uploaded as public buyer assets.

## Separate buyer-only publication workflow

`.github/workflows/heat3-production-publish.yml` is a manual, protected
workflow on coordinator `main`, separate from private signing/archive upload.
It accepts only an opaque private archive release ID. A read-only App token
scoped to `private-releases` downloads the signed index, its signature, and the
buyer bundle. The seller bundle's bytes are never requested. The
`production-publish` environment must contain
`HEAT3_PRIVATE_ARCHIVE_APP_CLIENT_ID` and
`HEAT3_PRIVATE_ARCHIVE_APP_PRIVATE_KEY` as environment-scoped values; this
workflow requests only `contents:read` for that token. The same App key is
separately required in `production-sign` for the archive write token. The
coordinator checks the exact source-artifact lineage, buyer bundle inventory
and hashes, update-manifest signature over the MSI, whole-file integrity, and
pinned buyer Authenticode before creating a separate write token scoped to the
configured buyer-only repository.

The public tag is `<ProductId>-vX.Y.Z`; no generic `/releases/latest` URL is
used, and both draft creation and final publication set `make_latest: false`.
The only allowed assets are the buyer MSI, buyer ZIP, `update-manifest-v1.json`,
`release-provenance.json`, and `SHA256SUMS`. The script rejects non-monotonic
versions and conflicting tags or assets, resumes only an exact matching draft,
and reads back the complete asset names, sizes, and digests before treating a
release as complete. Exact retries are read-only.

The buyer publisher's fixtures simulate `GITHUB_ACTIONS=true`, re-read the signed private archive inventory immediately before publication, and require the
reserved fixture Product ID, the fake `api.github.test` origin, and an
in-memory mocked HTTP function. This keeps fixture execution network-free on
both developer machines and CI. Exact-head Blacksmith Windows PR run
[48236930514](https://github.com/Snidget-lab/releases/actions/runs/48236930514)
passed on coordinator code commit `b130f6246856f88b0eb178c0cfc993c3b6d00b98`,
including the Rust signer tests, archive-index signature checks, buyer-only
publisher fixtures, workflow contract checks, and existing package fixtures.
The latest exact-head docs PR run
[48244026130](https://github.com/Snidget-lab/releases/actions/runs/48244026130)
passed on coordinator head `c75b7271d689408c0254ffd13fa6871b78c53668`.
The production workflow and publisher have not been dispatched. Public release
App credentials `HEAT3_PUBLIC_RELEASE_APP_CLIENT_ID` and
`HEAT3_PUBLIC_RELEASE_APP_PRIVATE_KEY` are still required in the protected
`production-publish` environment. The independent reviewer and approved
production trust inputs are also unresolved. No public tag, release, or buyer
asset has been created; do not dispatch this workflow until those gates and
Windows acceptance are recorded as passed.
