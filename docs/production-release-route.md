# HEAT3 production release route

## Selected boundary

The owner selected a public buyer coordinator and a separate private seller
archive.

- Public coordinator: `Snidget-lab/releases`. Public stable releases contain
  only buyer files for the exact Product ID and product-scoped tag.
- Private archive: `Snidget-lab/private-releases`. The seller package and
  private staging copies remain here. Seller files must never be attached to a
  public release or a public Actions artifact.
- Source: `Snidget-lab/heat-toolkit` remains private. Release inputs must be
  tied to an exact reviewed source commit and successful required CI.
- Windows release runner: Blacksmith Windows, as selected by the owner.
- Approval: the signing and buyer-publication transitions use separate
  protected environments. Both require a reviewer, prevent self-review,
  forbid administrator bypass, and permit deployments only from `main`.

## Intended job boundaries

1. The public coordinator's read-only preflight verifies the canonical repository,
   protected branch, environment rules, exact source commit, required CI, and
   source visibility. It does not build, sign, or publish.
2. A secret-free builder has been added in source draft [PR #154](https://github.com/Snidget-lab/heat-toolkit/pull/154),
   head `6df13bfd75fa481dde45066bdc62ab183bb0502d`, but the PR is not merged
   and the job has not run on `main`. It is gated to a push on `main`, all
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
   assets to `Snidget-lab/releases` using a destination-scoped write token.

Missing checks, approvals, trust inputs, artifacts, unexpected files, or
mismatched identities stop the run before publication. No job creates a public
development, fixture-only, or license-disabled build. Seller files never enter
public Actions artifacts or public releases.

`assert-source-eligibility.ps1` currently requires a full source SHA
already contained in private `main`, an exact push run of
`.github/workflows/rust.yml` on that SHA, all six required checks to succeed
(including `release-secret-scan`), and the legacy source signer and publisher
jobs to be skipped. Its fixtures cover these conditions. It does not yet
require or verify the private candidate artifact, its source run ID, or its
digest. Add those checks before connecting a signer. The current coordinator
invokes source eligibility after the `production-sign` environment approval;
the final route should expose read-only eligibility evidence first and request
production-sign approval only for the exact eligible candidate. The existing
preflight does not download source files or produce build artifacts.

The live source state is not release-eligible. Source `main` remains at
`4fd1937fa6d04ff39942605d07a2bd439f84c216`; its latest push run
[38173466104](https://github.com/Snidget-lab/heat-toolkit/actions/runs/38173466104)
failed at `rust-client / Check source hygiene`. Draft source PR #154 at
`6df13bfd75fa481dde45066bdc62ab183bb0502d` is not merged. Its latest exact-head
push run [48158889415](https://github.com/Snidget-lab/heat-toolkit/actions/runs/48158889415)
and PR run [48158902008](https://github.com/Snidget-lab/heat-toolkit/actions/runs/48158902008)
were queued at last read-back. Earlier exact-head runs exposed two candidate-test
harness issues; both are corrected in this head, and the runner-equivalent
local test passes. The eligibility gate rejects the current main and the
unmerged candidate.
The archive currently has Actions disabled. The coordinator must use a
repository-scoped credential for private archive access; it must not enable an
archive workflow or grant the archive token access to unrelated repositories.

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
the buyer update manifest. Both profiles must have schema-6 provenance for the
same full SHA on `refs/heads/main`, canonical version, Windows x64 target,
clean non-fixture source, the owner-approved license/update/artifact key
fingerprints, and matching per-file digest and size records.
Directory traversal, nested entries, reparse points, unexpected files,
cross-profile content, and checksum mismatches fail closed. The archive index
records both bundle digests and the exact source/product/version/run identity.

`tools/release/publish-private-archive.ps1` now validates the complete handoff
without extraction and can create/resume an unpublished prerelease draft in
the fixed private archive, upload only the buyer bundle, seller bundle, and
index, then verify the remote inventory and SHA-256 read-back. Its local-only
fixture path passed; the credentialed transport has not been exercised and is
not wired into the workflow. It checks the source identity claimed by the
index, so the future signing workflow must run the live source-eligibility
gate before invoking it with an archive-scoped token. Downloading and
verifying the buyer bundle in the separate publication job remains
unimplemented.

The source-ref and private-candidate-builder changes are proposed in source
draft [PR #154](https://github.com/Snidget-lab/heat-toolkit/pull/154), head
`6df13bfd75fa481dde45066bdc62ab183bb0502d`. The provenance writer accepts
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
Its workflow runs read-only settings and source-eligibility checks; it has no
build, signing, archive-upload, public-write, release, or tag step. The source
draft contains a gated secret-free candidate builder, but the builder is not
merged, enabled, or proven by an exact-main run. The coordinator still cannot
download or verify that private artifact.

Live settings read-back confirms that the public repository has the main and
product-tag rulesets and separate `production-sign` and
`production-publish` environments. Both environments require review, block
self-review and administrator bypass, and are limited to `main`. The configured
reviewer is currently the repository owner, who cannot approve their own run.
A second independent reviewer still has to be added before either production
transition is usable.

The following owner-approved production inputs also remain unresolved:
- HEAT3 Product ID and matching reviewed public license keyring;
- public whole-artifact verification keys and certificate pins;
- any required update-feed trust inputs;
- production signing material in its protected store.

No production secrets were read or created. No production signing job ran. The
public repository has no production tags or releases. Do not start production
signing or publication until the remaining review, trust, and Windows acceptance
gates are recorded as passed.
