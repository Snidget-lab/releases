$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'assert-source-eligibility.ps1'
$sha = '0123456789abcdef0123456789abcdef01234567'
$required = @('rust-client','rust-msrv','offline-license-vault','license-admin','hostile-input-fuzz','release-secret-scan')
$jobs = @(
    foreach ($name in $required) {
        [pscustomobject]@{ name = $name; status = 'completed'; conclusion = 'success' }
    }
    [pscustomobject]@{ name = 'release-sign'; status = 'completed'; conclusion = 'skipped' }
    [pscustomobject]@{ name = 'publish-buyer-release'; status = 'completed'; conclusion = 'skipped' }
)
$state = [pscustomobject]@{
    repository = [pscustomobject]@{ full_name = 'Snidget-lab/heat-toolkit'; private = $true; default_branch = 'main' }
    comparison = [pscustomobject]@{ status = 'ahead'; behind_by = 0 }
    workflow_runs = @([pscustomobject]@{
        id = 987654321; run_number = 25; run_attempt = 1
        head_sha = $sha; head_branch = 'main'; event = 'push'
        path = '.github/workflows/rust.yml'; status = 'completed'; conclusion = 'success'
        updated_at = '2026-12-08T10:00:00Z'
    })
    jobs = $jobs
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

& $guard -SourceSha $sha -FixtureState $state | Out-Null
Write-Output 'ACCEPTED one exact main push run with six green checks and skipped production jobs'
Test-Rejected 'public source repository' { param($x) $x.repository.private = $false }
Test-Rejected 'wrong default branch' { param($x) $x.repository.default_branch = 'release' }
Test-Rejected 'commit is not on main' { param($x) $x.comparison.status = 'diverged' }
Test-Rejected 'main advanced beyond source commit' { param($x) $x.comparison.behind_by = 1 }
Test-Rejected 'no exact-SHA main push run' { param($x) $x.workflow_runs = @() }
Test-Rejected 'PR run instead of main push run' { param($x) $x.workflow_runs[0].event = 'pull_request' }
Test-Rejected 'wrong source workflow file' { param($x) $x.workflow_runs[0].path = '.github/workflows/other.yml' }
Test-Rejected 'failed required release-secret-scan' { param($x) $x.jobs[5].conclusion = 'failure' }
Test-Rejected 'missing required hostile-input-fuzz' { param($x) $x.jobs = @($x.jobs | Where-Object name -ne 'hostile-input-fuzz') }
Test-Rejected 'signer ran in source CI' { param($x) $x.jobs[6].conclusion = 'success' }
Test-Rejected 'publisher ran in source CI' { param($x) $x.jobs[7].conclusion = 'success' }
Test-Rejected 'newer exact-SHA main run failed' {
    param($x)
    $latest = Copy-State $x.workflow_runs[0]
    $latest.id = 987654322
    $latest.run_number = 26
    $latest.conclusion = 'failure'
    $latest.updated_at = '2026-12-08T11:00:00Z'
    $x.workflow_runs = @($x.workflow_runs[0], $latest)
}
Test-Rejected 'abbreviated source SHA' {} '0123456789abcdef01234567'
Write-Output 'Source eligibility fixture tests: PASS (1 eligible, 13 fail-closed cases).'
