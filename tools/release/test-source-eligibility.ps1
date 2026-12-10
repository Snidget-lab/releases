param([string]$SourceWorkflowPath)

$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'assert-source-eligibility.ps1'
$sha = '0123456789abcdef0123456789abcdef01234567'
$prHead = '11223344556677889900aabbccddeeff00112233'
$oldHead = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
$required = @('rust-client','rust-msrv','license-admin','offline-license-vault','hostile-input-fuzz','release-secret-scan')
$jobs = @(
    foreach ($name in $required) {
        [pscustomobject]@{ name = $name; status = 'completed'; conclusion = 'success' }
    }
    [pscustomobject]@{ name = 'release-candidate-build'; status = 'completed'; conclusion = 'success' }
)
$candidateArtifactName = "heat3-private-source-candidate-$sha-run-987654321-attempt-1"
$sourceWorkflowText = @'
name: Rust CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  rust-msrv:
    runs-on: windows-latest
  rust-client:
    runs-on: windows-latest
  release-secret-scan:
    runs-on: windows-latest
  license-admin:
    runs-on: windows-latest
  offline-license-vault:
    runs-on: windows-latest
  hostile-input-fuzz:
    runs-on: windows-latest
  release-candidate-build:
    runs-on: windows-latest
    if: github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.HEAT3_PRIVATE_CANDIDATE_BUILD_ENABLED == 'true'
    needs: [rust-msrv, rust-client, release-secret-scan, license-admin, offline-license-vault, hostile-input-fuzz]
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
      - run: .\tools\release\prepare-private-build-candidate.ps1
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: heat3-private-source-candidate-${{ github.sha }}-run-${{ github.run_id }}-attempt-${{ github.run_attempt }}
          if-no-files-found: error
          retention-days: 7
'@
$state = [pscustomobject]@{
    repository = [pscustomobject]@{ full_name = 'Snidget-lab/heat-toolkit'; private = $true; default_branch = 'main' }
    main_branch = [pscustomobject]@{ name = 'main'; commit = [pscustomobject]@{ sha = $sha }; protected = $false }
    default_branch_sha = $sha
    source_commit = [pscustomobject]@{
        sha = $sha
        author = [pscustomobject]@{ login = 'source-author' }
        committer = [pscustomobject]@{ login = 'source-committer' }
    }
    source_metadata = [pscustomobject]@{ update_destination = 'https://github.com/Snidget-lab/releases/releases/' }
    buyer_feed = [pscustomobject]@{
        repository_name = 'releases'
        repository_full_name = 'Snidget-lab/releases'
        url = 'https://github.com/Snidget-lab/releases/releases/'
    }
    workflow_actor = 'workflow-actor'
    workflow_triggering_actor = 'retry-actor'
    source_workflow_text = $sourceWorkflowText
    associated_pull_requests = @([pscustomobject]@{
        pull_request = [pscustomobject]@{
            number = 55
            state = 'closed'
            merged = $true
            merge_commit_sha = $sha
            merged_at = '2026-12-09T09:00:00Z'
            base = [pscustomobject]@{ ref = 'main'; repo = [pscustomobject]@{ full_name = 'Snidget-lab/heat-toolkit' } }
            head = [pscustomobject]@{ sha = $prHead }
            user = [pscustomobject]@{ login = 'pr-author' }
            merged_by = [pscustomobject]@{ login = 'integrator' }
        }
        head_commit = [pscustomobject]@{
            sha = $prHead
            author = [pscustomobject]@{ login = 'head-author' }
            committer = [pscustomobject]@{ login = 'head-committer' }
            commit = [pscustomobject]@{ committer = [pscustomobject]@{ date = '2026-12-09T08:00:00Z' } }
        }
        reviews = @([pscustomobject]@{
            state = 'APPROVED'
            commit_id = $prHead
            submitted_at = '2026-12-09T08:30:00Z'
            user = [pscustomobject]@{ login = 'reviewer' }
        })
    })
    workflow_runs = @([pscustomobject]@{
        id = 987654321; run_number = 25; run_attempt = 1
        head_sha = $sha; head_branch = 'main'; event = 'push'
        path = '.github/workflows/rust.yml'; status = 'completed'; conclusion = 'success'
        created_at = '2026-12-09T10:30:00Z'
        updated_at = '2026-12-09T11:00:00Z'
    })
    jobs = $jobs
    artifacts = @([pscustomobject]@{
        id = 135792468; name = $candidateArtifactName; expired = $false
        size_in_bytes = 4096; digest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
        workflow_run = [pscustomobject]@{ id = 987654321; head_sha = $sha; head_branch = 'main' }
    })
}

function Copy-State([object]$Value) {
    # Preserve ISO timestamp strings; ConvertFrom-Json may coerce them to local DateTime values.
    $serialized = [System.Management.Automation.PSSerializer]::Serialize($Value, 30)
    return [System.Management.Automation.PSSerializer]::Deserialize($serialized)
}
function Test-Rejected([string]$Name, [scriptblock]$Mutation, [string]$CandidateSha = $sha) {
    $candidate = Copy-State $state
    & $Mutation $candidate
    $rejected = $false
    try {
        & $guard -SourceSha $CandidateSha -FixtureState $candidate | Out-Null
    } catch {
        $rejected = $true
    }
    if (-not $rejected) { throw "Expected source eligibility to reject '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

$eligible = & $guard -SourceSha $sha -FixtureState $state
if ($eligible.SourceRunId -cne '987654321' -or $eligible.SourceRunAttempt -cne '1' -or
    $eligible.SourceSha -cne $sha -or $eligible.ArchiveDate -cne '20261209' -or
    $eligible.ArtifactId -cne '135792468' -or
    $eligible.ArtifactName -cne $candidateArtifactName -or
    $eligible.ArtifactDigest -cne [string]$state.artifacts[0].digest -or
    $eligible.SourcePullRequestNumber -cne '55' -or
    $eligible.IndependentReviewer -cne 'reviewer') {
    throw 'Source eligibility returned a run, PR or artifact identity different from the validated fixture.'
}
$resolvedFromMain = & $guard -FixtureState $state
if ($resolvedFromMain.SourceSha -cne $sha) { throw 'Source eligibility did not resolve the exact default branch SHA.' }
$utcBoundary = Copy-State $state
$utcBoundary.workflow_runs[0].created_at = '2026-12-10T00:30:00+02:00'
$utcEligible = & $guard -SourceSha $sha -FixtureState $utcBoundary
if ($utcEligible.ArchiveDate -cne '20261209') {
    throw 'Archive date did not preserve the timezone offset across the UTC date boundary.'
}
Write-Output 'ACCEPTED exact synthetic source eligibility with absent retired jobs and successful unsigned candidate build.'
if ($SourceWorkflowPath) {
    # This optional input is used only by the private CI with its own local
    # source checkout. Never copy a private workflow or SHA to public CI.
    $actual = Copy-State $state
    $actual.source_workflow_text = Get-Content -LiteralPath $SourceWorkflowPath -Raw
    $result = & $guard -SourceSha $sha -FixtureState $actual
    if ($result.SourceSha -cne $sha -or $result.ArtifactName -cne $candidateArtifactName) {
        throw 'Exact private workflow compatibility fixture returned an unexpected identity.'
    }
    Write-Output 'PASS: actual checked-out source workflow satisfies new eligibility contract with synthetic API metadata.'
}

Test-Rejected 'public source repository' { param($x) $x.repository.private = $false }
Test-Rejected 'wrong default branch' { param($x) $x.repository.default_branch = 'release' }
Test-Rejected 'source main moved after preflight' {
    param($x)
    $moved = 'ffffffffffffffffffffffffffffffffffffffff'
    $x.default_branch_sha = $moved
    $x.main_branch.commit.sha = $moved
}
Test-Rejected 'direct push without associated PR' { param($x) $x.associated_pull_requests = @() }
Test-Rejected 'PR not merged into main' {
    param($x)
    $x.associated_pull_requests[0].pull_request.state = 'open'
    $x.associated_pull_requests[0].pull_request.merged_at = $null
}
Test-Rejected 'associated PR merge result is not the exact source SHA' { param($x) $x.associated_pull_requests[0].pull_request.merge_commit_sha = $oldHead }
Test-Rejected 'associated PR merge SHA missing' { param($x) $x.associated_pull_requests[0].pull_request.merge_commit_sha = $null }
Test-Rejected 'associated PR not actually merged' { param($x) $x.associated_pull_requests[0].pull_request.merged = $false }
Test-Rejected 'associated PR targets another repository' { param($x) $x.associated_pull_requests[0].pull_request.base.repo.full_name = 'Snidget-lab/other' }
Test-Rejected 'source commit response belongs to another SHA' { param($x) $x.source_commit.sha = $oldHead }
Test-Rejected 'PR head commit response belongs to another SHA' { param($x) $x.associated_pull_requests[0].head_commit.sha = $oldHead }
Test-Rejected 'source author identity missing' { param($x) $x.source_commit.author.login = '' }
Test-Rejected 'source committer identity missing' { param($x) $x.source_commit.committer = $null }
Test-Rejected 'PR head author identity missing' { param($x) $x.associated_pull_requests[0].head_commit.author = $null }
Test-Rejected 'PR head committer identity missing' { param($x) $x.associated_pull_requests[0].head_commit.committer.login = '' }
Test-Rejected 'approval by retry triggering actor only' { param($x) $x.associated_pull_requests[0].reviews[0].user.login = 'retry-actor' }
Test-Rejected 'missing retry triggering actor identity' { param($x) $x.workflow_triggering_actor = '' }
Test-Rejected 'no approval' { param($x) $x.associated_pull_requests[0].reviews = @() }
Test-Rejected 'approval by PR author only' {
    param($x) $x.associated_pull_requests[0].reviews[0].user.login = 'pr-author'
}
Test-Rejected 'approval by integration actor only' {
    param($x) $x.associated_pull_requests[0].reviews[0].user.login = 'integrator'
}
Test-Rejected 'approval by workflow initiator only' {
    param($x) $x.associated_pull_requests[0].reviews[0].user.login = 'workflow-actor'
}
Test-Rejected 'review without attributable identity' { param($x) $x.associated_pull_requests[0].reviews[0].user.login = '' }
Test-Rejected 'review without submission timestamp' { param($x) $x.associated_pull_requests[0].reviews[0].submitted_at = '' }
Test-Rejected 'review timestamp without timezone' { param($x) $x.associated_pull_requests[0].reviews[0].submitted_at = '2026-12-09T08:30:00' }
Test-Rejected 'approval by source commit author only' {
    param($x) $x.associated_pull_requests[0].reviews[0].user.login = 'source-author'
}
Test-Rejected 'stale approval before latest head push' {
    param($x)
    $x.associated_pull_requests[0].reviews[0].commit_id = $oldHead
    $x.associated_pull_requests[0].reviews[0].submitted_at = '2026-12-09T07:59:00Z'
}
Test-Rejected 'dismissed approval' {
    param($x) $x.associated_pull_requests[0].reviews[0].state = 'DISMISSED'
}
Test-Rejected 'missing workflow initiator identity' { param($x) $x.workflow_actor = '' }
Test-Rejected 'missing PR integration identity' { param($x) $x.associated_pull_requests[0].pull_request.merged_by.login = '' }
Test-Rejected 'missing PR head commit timestamp' { param($x) $x.associated_pull_requests[0].head_commit.commit.committer.date = '' }
Test-Rejected 'missing buyer feed repository' { param($x) $x.buyer_feed.repository_name = '' }
Test-Rejected 'buyer feed is private source' {
    param($x)
    $x.buyer_feed.repository_name = 'heat-toolkit'
    $x.buyer_feed.repository_full_name = 'Snidget-lab/heat-toolkit'
    $x.buyer_feed.url = 'https://github.com/Snidget-lab/heat-toolkit/releases/'
    $x.source_metadata.update_destination = 'https://github.com/Snidget-lab/heat-toolkit/releases/'
}
Test-Rejected 'buyer feed is another public repo even when metadata matches' {
    param($x)
    $x.buyer_feed.repository_name = 'other'
    $x.buyer_feed.repository_full_name = 'Snidget-lab/other'
    $x.buyer_feed.url = 'https://github.com/Snidget-lab/other/releases/'
    $x.source_metadata.update_destination = $x.buyer_feed.url
}
Test-Rejected 'buyer feed URL differs from repository' { param($x) $x.buyer_feed.url = 'https://github.com/Snidget-lab/other/releases/' }
Test-Rejected 'source metadata does not bind the buyer feed' { param($x) $x.source_metadata.update_destination = $null }
Test-Rejected 'no exact-SHA main push run' { param($x) $x.workflow_runs = @() }
Test-Rejected 'PR run instead of main push run' { param($x) $x.workflow_runs[0].event = 'pull_request' }
Test-Rejected 'wrong source workflow file' { param($x) $x.workflow_runs[0].path = '.github/workflows/other.yml' }
Test-Rejected 'failed required release-secret-scan' { param($x) $x.jobs[5].conclusion = 'failure' }
Test-Rejected 'candidate builder did not succeed' { param($x) $x.jobs[6].conclusion = 'skipped' }
Test-Rejected 'missing required hostile-input-fuzz' { param($x) $x.jobs = @($x.jobs | Where-Object name -ne 'hostile-input-fuzz') }
Test-Rejected 'signer ran in source CI' { param($x) $x.jobs += [pscustomobject]@{ name = 'release-sign'; status = 'completed'; conclusion = 'success' } }
Test-Rejected 'publisher ran in source CI' { param($x) $x.jobs += [pscustomobject]@{ name = 'publish-buyer-release'; status = 'completed'; conclusion = 'success' } }
Test-Rejected 'source workflow evidence missing' { param($x) $x.source_workflow_text = '' }
Test-Rejected 'retired signer definition even if skipped' { param($x) $x.source_workflow_text += "`n  release-sign:`n    if: false`n" }
Test-Rejected 'retired publisher definition even if skipped' { param($x) $x.source_workflow_text += "`n  publish-buyer-release:`n    if: false`n" }
Test-Rejected 'retired signer in reported jobs even if skipped' { param($x) $x.jobs += [pscustomobject]@{ name = 'release-sign'; status = 'completed'; conclusion = 'skipped' } }
Test-Rejected 'missing required source builder definition' { param($x) $x.source_workflow_text = $x.source_workflow_text.Replace('  release-candidate-build:', '  other:') }
Test-Rejected 'source builder no longer main-only' { param($x) $x.source_workflow_text = $x.source_workflow_text.Replace('refs/heads/main', 'refs/heads/other') }
Test-Rejected 'source builder missing gate' { param($x) $x.source_workflow_text = $x.source_workflow_text.Replace('offline-license-vault, hostile-input-fuzz]', 'offline-license-vault]') }
Test-Rejected 'source workflow write permission' { param($x) $x.source_workflow_text = $x.source_workflow_text.Replace('contents: read', 'contents: write') }
Test-Rejected 'source workflow credential access' { param($x) $x.source_workflow_text += '${{ secrets.HEAT3_UPDATE_SIGNING_SEED }}' }
Test-Rejected 'source workflow tag trigger' { param($x) $x.source_workflow_text += "`n    tags: [v*]`n" }
Test-Rejected 'candidate artifact is missing' { param($x) $x.artifacts = @() }
Test-Rejected 'candidate artifact is duplicated' { param($x) $x.artifacts = @($x.artifacts[0], $x.artifacts[0]) }
Test-Rejected 'candidate artifact belongs to another run' { param($x) $x.artifacts[0].workflow_run.id = 987654322 }
Test-Rejected 'candidate artifact belongs to another commit' { param($x) $x.artifacts[0].workflow_run.head_sha = ('f' * 40) }
Test-Rejected 'candidate artifact exposes a mismatched attempt' { param($x) $x.artifacts[0].workflow_run | Add-Member -NotePropertyName run_attempt -NotePropertyValue 2 -Force }
Test-Rejected 'candidate artifact name belongs to another attempt' { param($x) $x.artifacts[0].name = "heat3-private-source-candidate-$sha-run-987654321-attempt-2" }
Test-Rejected 'candidate artifact name belongs to another run' { param($x) $x.artifacts[0].name = "heat3-private-source-candidate-$sha-run-987654322-attempt-1" }
Test-Rejected 'candidate artifact has no GitHub digest' { param($x) $x.artifacts[0].digest = '' }
Test-Rejected 'candidate artifact exceeds the size limit' { param($x) $x.artifacts[0].size_in_bytes = 1073741825 }
Test-Rejected 'candidate artifact expired' { param($x) $x.artifacts[0].expired = $true }
Test-Rejected 'newer exact-SHA main run failed' {
    param($x)
    $latest = Copy-State $x.workflow_runs[0]
    $latest.id = 987654322
    $latest.run_number = 26
    $latest.conclusion = 'failure'
    $latest.updated_at = '2026-12-09T12:00:00Z'
    $x.workflow_runs = @($x.workflow_runs[0], $latest)
}
Test-Rejected 'source workflow run id is missing' { param($x) $x.workflow_runs[0].id = $null }
Test-Rejected 'source workflow run attempt is missing' { param($x) $x.workflow_runs[0].run_attempt = $null }
Test-Rejected 'source workflow run has no timezone-aware creation timestamp' { param($x) $x.workflow_runs[0].created_at = '' }
Test-Rejected 'source workflow run creation timestamp has no timezone' { param($x) $x.workflow_runs[0].created_at = '2026-12-09T10:30:00' }
Test-Rejected 'PR merge timestamp has no timezone' { param($x) $x.associated_pull_requests[0].pull_request.merged_at = '2026-12-09T09:00:00' }
Test-Rejected 'PR head timestamp has no timezone' { param($x) $x.associated_pull_requests[0].head_commit.commit.committer.date = '2026-12-09T08:00:00' }
Test-Rejected 'abbreviated source SHA' {} '0123456789abcdef01234567'
Write-Output 'Source eligibility fixture tests: PASS (positive and negative cases; actual source workflow check only when explicitly supplied).'
