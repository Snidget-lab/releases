param(
    [string]$Repository = 'Snidget-lab/heat-toolkit',
    [string]$SourceSha = '',
    [string]$ApiRoot = 'https://api.github.com',
    [object]$FixtureState
)

$ErrorActionPreference = 'Stop'
if ($SourceSha -and $SourceSha -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Source SHA must be one full lowercase 40-character commit ID.'
}
$requiredChecks = @('rust-client','rust-msrv','offline-license-vault','license-admin','hostile-input-fuzz','release-secret-scan')
$requiredJobs = $requiredChecks + @('release-candidate-build')
$mustSkip = @('release-sign', 'publish-buyer-release')

function Assert-SourceEligibility([object]$State, [string]$Sha) {
    if (-not $Sha) { $Sha = [string]$State.default_branch_sha }
    if ($State.repository.full_name -cne 'Snidget-lab/heat-toolkit' -or
        $State.repository.private -ne $true -or
        $State.repository.default_branch -cne 'main') {
        throw 'Release source must be the private Snidget-lab/heat-toolkit repository with default branch main.'
    }
    if ($State.main_branch.name -cne 'main' -or $State.main_branch.protected -ne $true) {
        throw 'Source main must be protected by active branch protection or rulesets before release eligibility.'
    }
    if ($Sha -cnotmatch '^[0-9a-f]{40}$') {
        throw 'Source SHA must be one full lowercase 40-character commit ID.'
    }
    if ($State.comparison.status -cnotin @('ahead', 'identical') -or
        [int]$State.comparison.behind_by -ne 0) {
        throw 'The source commit is not an ancestor of the current protected main branch.'
    }

    $matchingRuns = @($State.workflow_runs | Where-Object {
        $_.head_sha -ceq $Sha -and $_.head_branch -ceq 'main' -and
        $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
    } | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
    if ($matchingRuns.Count -eq 0) {
        throw 'No exact-SHA push run of the canonical source workflow exists on main.'
    }
    $run = $matchingRuns[0]
    if ($run.status -cne 'completed' -or $run.conclusion -cne 'success') {
        throw 'The latest exact-SHA main push run of the canonical workflow did not succeed.'
    }
    $createdAtText = [string]$run.created_at
    $createdAt = [DateTimeOffset]::MinValue
    if ($createdAtText -notmatch '(?:Z|[+-][0-9]{2}:[0-9]{2})$' -or
        -not [DateTimeOffset]::TryParse($createdAtText, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$createdAt)) {
        throw 'The exact source run has no valid timezone-aware creation timestamp.'
    }
    $archiveDate = $createdAt.UtcDateTime.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture)

    $jobs = @($State.jobs)
    foreach ($name in $requiredJobs) {
        $matches = @($jobs | Where-Object { $_.name -ceq $name })
        if ($matches.Count -ne 1 -or $matches[0].status -cne 'completed' -or $matches[0].conclusion -cne 'success') {
            throw "Required exact-SHA source job '$name' is missing or unsuccessful."
        }
    }
    foreach ($name in $mustSkip) {
        $matches = @($jobs | Where-Object { $_.name -ceq $name })
        if ($matches.Count -ne 1 -or $matches[0].status -cne 'completed' -or $matches[0].conclusion -cne 'skipped') {
            throw "Source job '$name' must remain skipped in the source push run."
        }
    }

    $expectedArtifactName = "heat3-private-source-candidate-$Sha"
    $matchingArtifacts = @($State.artifacts | Where-Object { $_.name -ceq $expectedArtifactName })
    if ($matchingArtifacts.Count -ne 1) {
        throw 'The exact source run must contain exactly one SHA-scoped private candidate artifact.'
    }
    $artifact = $matchingArtifacts[0]
    if ($artifact.expired -ne $false -or [long]$artifact.id -le 0 -or
        [long]$artifact.size_in_bytes -le 0 -or [long]$artifact.size_in_bytes -gt 1073741824 -or
        [string]$artifact.digest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        [long]$artifact.workflow_run.id -ne [long]$run.id -or
        [string]$artifact.workflow_run.head_sha -cne $Sha -or
        [string]$artifact.workflow_run.head_branch -cne 'main') {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run and SHA.'
    }

    Write-Host 'Source release eligibility and artifact metadata: PASS.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
    }
}

if ($FixtureState) {
    Assert-SourceEligibility -State $FixtureState -Sha $SourceSha
    return
}

if ([string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
    throw 'A repository-scoped read token is required to inspect private source and CI state.'
}
$headers = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
    Authorization = "Bearer $env:GITHUB_TOKEN"
}
$root = $ApiRoot.TrimEnd('/')
function Get-GitHubJson([string]$Path) {
    try {
        $response = Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
        return $response
    } catch {
        throw 'A required GitHub source API read failed.'
    }
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
if (-not $SourceSha) {
    $SourceSha = [string]$branchState.commit.sha
}
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') {
    throw 'The protected source branch did not resolve to a full commit ID.'
}
$encodedSha = [Uri]::EscapeDataString($SourceSha)
$comparison = Get-GitHubJson "repos/$Repository/compare/$encodedSha...$([Uri]::EscapeDataString($defaultBranch))"
$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq $defaultBranch -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) {
    $state = [pscustomobject]@{ repository = $repositoryState; main_branch = $branchState; comparison = $comparison; workflow_runs = @(); jobs = @(); default_branch_sha = $SourceSha }
    Assert-SourceEligibility -State $state -Sha $SourceSha
}
$run = $matchingRuns[0]
$jobsResponse = Get-GitHubJson "repos/$Repository/actions/runs/$($run.id)/jobs?per_page=100"
$artifactResponse = Get-GitHubJson "repos/$Repository/actions/runs/$($run.id)/artifacts?per_page=100"
$artifacts = [Collections.Generic.List[object]]::new()
foreach ($artifact in @($artifactResponse.artifacts)) { $artifacts.Add($artifact) }
$expectedArtifactCount = [int]$artifactResponse.total_count
$page = 2
while ($artifacts.Count -lt $expectedArtifactCount -and $page -le 100) {
    $nextPage = Get-GitHubJson "repos/$Repository/actions/runs/$($run.id)/artifacts?per_page=100&page=$page"
    foreach ($artifact in @($nextPage.artifacts)) { $artifacts.Add($artifact) }
    if (@($nextPage.artifacts).Count -eq 0) { throw 'GitHub returned an incomplete source artifact listing.' }
    $page++
}
if ($artifacts.Count -lt $expectedArtifactCount) { throw 'Source run has too many artifacts to inspect safely.' }
$state = [pscustomobject]@{
    repository = $repositoryState
    main_branch = $branchState
    comparison = $comparison
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
    default_branch_sha = $SourceSha
}
Assert-SourceEligibility -State $state -Sha $SourceSha
