$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'assert-source-eligibility.ps1'
$sha = '0123456789abcdef0123456789abcdef01234567'
$required = @('rust-client','rust-msrv','offline-license-vault','license-admin','hostile-input-fuzz','release-secret-scan')
$jobs = @(
    foreach ($name in $required) {
        [pscustomobject]@{ name = $name; status = 'completed'; conclusion = 'success' }
    }
    [pscustomobject]@{ name = 'release-candidate-build'; status = 'completed'; conclusion = 'success' }
    [pscustomobject]@{ name = 'release-sign'; status = 'completed'; conclusion = 'skipped' }
    [pscustomobject]@{ name = 'publish-buyer-release'; status = 'completed'; conclusion = 'skipped' }
)
$candidateArtifactName = "heat3-private-source-candidate-$sha"
$state = [pscustomobject]@{
    repository = [pscustomobject]@{ full_name = 'Snidget-lab/heat-toolkit'; private = $true; default_branch = 'main' }
    main_branch = [pscustomobject]@{ name = 'main'; protected = $true }
    default_branch_sha = $sha
    comparison = [pscustomobject]@{ status = 'ahead'; behind_by = 0 }
    workflow_runs = @([pscustomobject]@{
        id = 987654321; run_number = 25; run_attempt = 1
        head_sha = $sha; head_branch = 'main'; event = 'push'
        path = '.github/workflows/rust.yml'; status = 'completed'; conclusion = 'success'
        created_at = '2026-12-09T23:30:00Z'
        updated_at = '2026-12-08T10:00:00Z'
    })
    jobs = $jobs
    artifacts = @([pscustomobject]@{
        id = 135792468; name = $candidateArtifactName; expired = $false
        size_in_bytes = 4096; digest = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
        workflow_run = [pscustomobject]@{ id = 987654321; head_sha = $sha; head_branch = 'main' }
    })
}

function Copy-State([object]$Value) {
    return ($Value | ConvertTo-Json -Depth 30 | ConvertFrom-Json)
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
    $eligible.ArtifactDigest -cne [string]$state.artifacts[0].digest) {
    throw 'Source eligibility returned a run or artifact identity different from the validated fixture.'
}
$resolvedFromMain = & $guard -FixtureState $state
if ($resolvedFromMain.SourceSha -cne $sha) { throw 'Source eligibility did not resolve the protected default branch SHA.' }
$utcBoundary = Copy-State $state
$utcBoundary.workflow_runs[0].created_at = '2026-12-10T01:30:00+02:00'
$utcEligible = & $guard -SourceSha $sha -FixtureState $utcBoundary
if ($utcEligible.ArchiveDate -cne '20261209') {
    throw 'Archive date did not use the exact source run timestamp normalized to UTC.'
}
Write-Output 'ACCEPTED one exact main push run with six green checks, a successful candidate build, a source-bound artifact, and skipped production jobs'
Test-Rejected 'public source repository' { param($x) $x.repository.private = $false }
Test-Rejected 'wrong default branch' { param($x) $x.repository.default_branch = 'release' }
Test-Rejected 'unprotected main branch' { param($x) $x.main_branch.protected = $false }
Test-Rejected 'commit is not on main' { param($x) $x.comparison.status = 'diverged' }
Test-Rejected 'main advanced beyond source commit' { param($x) $x.comparison.behind_by = 1 }
Test-Rejected 'no exact-SHA main push run' { param($x) $x.workflow_runs = @() }
Test-Rejected 'PR run instead of main push run' { param($x) $x.workflow_runs[0].event = 'pull_request' }
Test-Rejected 'wrong source workflow file' { param($x) $x.workflow_runs[0].path = '.github/workflows/other.yml' }
Test-Rejected 'failed required release-secret-scan' { param($x) $x.jobs[5].conclusion = 'failure' }
Test-Rejected 'candidate builder did not succeed' { param($x) $x.jobs[6].conclusion = 'skipped' }
Test-Rejected 'missing required hostile-input-fuzz' { param($x) $x.jobs = @($x.jobs | Where-Object name -ne 'hostile-input-fuzz') }
Test-Rejected 'signer ran in source CI' { param($x) $x.jobs[7].conclusion = 'success' }
Test-Rejected 'publisher ran in source CI' { param($x) $x.jobs[8].conclusion = 'success' }
Test-Rejected 'candidate artifact is missing' { param($x) $x.artifacts = @() }
Test-Rejected 'candidate artifact is duplicated' { param($x) $x.artifacts = @($x.artifacts[0], $x.artifacts[0]) }
Test-Rejected 'candidate artifact belongs to another run' { param($x) $x.artifacts[0].workflow_run.id = 987654322 }
Test-Rejected 'candidate artifact belongs to another commit' { param($x) $x.artifacts[0].workflow_run.head_sha = ('f' * 40) }
Test-Rejected 'candidate artifact has no GitHub digest' { param($x) $x.artifacts[0].digest = '' }
Test-Rejected 'candidate artifact exceeds the size limit' { param($x) $x.artifacts[0].size_in_bytes = 1073741825 }
Test-Rejected 'candidate artifact expired' { param($x) $x.artifacts[0].expired = $true }
Test-Rejected 'newer exact-SHA main run failed' {
    param($x)
    $latest = Copy-State $x.workflow_runs[0]
    $latest.id = 987654322
    $latest.run_number = 26
    $latest.conclusion = 'failure'
    $latest.updated_at = '2026-12-08T11:00:00Z'
    $x.workflow_runs = @($x.workflow_runs[0], $latest)
}
Test-Rejected 'source workflow run has no timezone-aware creation timestamp' { param($x) $x.workflow_runs[0].created_at = '' }
Test-Rejected 'abbreviated source SHA' {} '0123456789abcdef01234567'
Write-Output 'Source eligibility fixture tests: PASS (1 eligible, 23 fail-closed cases).'
