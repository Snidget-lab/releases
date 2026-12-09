param(
    [string]$Repository = 'Snidget-lab/heat-toolkit',
    [string]$SourceSha = '',
    [string]$ApiRoot = 'https://api.github.com',
    [string]$BuyerFeedRepository = '',
    [string]$BuyerFeedUrl = '',
    [object]$FixtureState
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($BuyerFeedRepository)) {
    $BuyerFeedRepository = [string]$env:HEAT3_BUYER_FEED_REPOSITORY
}
if ([string]::IsNullOrWhiteSpace($BuyerFeedUrl)) {
    $BuyerFeedUrl = [string]$env:HEAT3_BUYER_FEED_URL
}
if ($SourceSha -and $SourceSha -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Source SHA must be one full lowercase 40-character commit ID.'
}
$requiredChecks = @('rust-client','rust-msrv','license-admin','offline-license-vault','hostile-input-fuzz','release-secret-scan')
$requiredJobs = $requiredChecks + @('release-candidate-build')
$mustSkip = @('release-sign', 'publish-buyer-release')

function ConvertTo-StrictTimestamp([string]$Text, [string]$Label) {
    $parsed = [DateTimeOffset]::MinValue
    if ([string]::IsNullOrWhiteSpace($Text) -or
        $Text -notmatch '(?:Z|[+-][0-9]{2}:[0-9]{2})$' -or
        -not [DateTimeOffset]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        throw "$Label is missing or is not a timezone-aware timestamp."
    }
    return $parsed
}

function Assert-BuyerFeedBinding([object]$State) {
    $name = [string]$State.buyer_feed.repository_name
    $url = [string]$State.buyer_feed.url
    if ($name -cnotmatch '^[A-Za-z0-9._-]{1,100}$' -or
        $name.ToLowerInvariant() -cin @('releases', 'private-releases', 'heat-toolkit')) {
        throw 'A separate buyer-only repository name must be explicitly configured; coordinator, source and archive repositories are forbidden.'
    }
    $fullName = "Snidget-lab/$name"
    $expectedUrl = "https://github.com/$fullName/releases/"
    if ($url -cne $expectedUrl -or
        [string]$State.buyer_feed.repository_full_name -cne $fullName) {
        throw 'Buyer feed repository and release URL do not identify the same separate Snidget-lab destination.'
    }
    if ([string]$State.source_metadata.update_destination -cne $expectedUrl) {
        throw 'Source installer metadata does not point to the separately configured buyer-only feed. Production admission is closed.'
    }
}

function Assert-IndependentMergedPullRequest([object]$State) {
    if ([string]::IsNullOrWhiteSpace([string]$State.workflow_actor)) {
        throw 'The workflow initiator identity is unavailable; independent source approval cannot be established.'
    }
    if ($null -eq $State.source_commit) {
        throw 'The exact source commit metadata is unavailable; source author exclusion cannot be established.'
    }
    $associations = @($State.associated_pull_requests | Where-Object { $null -ne $_ })
    if ($associations.Count -eq 0) {
        throw 'GitHub does not associate the exact source commit with a pull request; direct pushes are ineligible.'
    }

    foreach ($association in $associations) {
        $pull = $association.pull_request
        if ($null -eq $pull -or $pull.state -cne 'closed' -or
            [string]::IsNullOrWhiteSpace([string]$pull.merged_at) -or
            $pull.base.ref -cne 'main') {
            continue
        }
        $headSha = [string]$pull.head.sha
        $pullAuthor = [string]$pull.user.login
        $mergeActor = [string]$pull.merged_by.login
        if ($headSha -cnotmatch '^[0-9a-f]{40}$' -or
            [string]::IsNullOrWhiteSpace($pullAuthor) -or
            [string]::IsNullOrWhiteSpace($mergeActor) -or
            $null -eq $association.head_commit) {
            throw 'Merged source PR metadata is incomplete; reviewer independence and freshness cannot be proven.'
        }
        $headCommitDate = ConvertTo-StrictTimestamp ([string]$association.head_commit.commit.committer.date) 'PR head commit committer date'
        $mergedAt = ConvertTo-StrictTimestamp ([string]$pull.merged_at) 'PR merge timestamp'
        if ($mergedAt -lt $headCommitDate) {
            throw 'PR merge timestamp precedes its head commit; source review evidence is inconclusive.'
        }

        $excludedIdentities = @(
            $pullAuthor,
            $mergeActor,
            [string]$State.workflow_actor,
            [string]$State.source_commit.author.login,
            [string]$State.source_commit.committer.login,
            [string]$association.head_commit.author.login,
            [string]$association.head_commit.committer.login
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.ToLowerInvariant() }

        $reviews = @($association.reviews | Where-Object {
            $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.user.login) -and
            -not [string]::IsNullOrWhiteSpace([string]$_.submitted_at)
        })
        $reviewGroups = @($reviews | Group-Object -Property { ([string]$_.user.login).ToLowerInvariant() })
        foreach ($group in $reviewGroups) {
            $ordered = @($group.Group | Sort-Object -Property @{
                Expression = { [DateTimeOffset]::Parse([string]$_.submitted_at, [Globalization.CultureInfo]::InvariantCulture) }
                Descending = $true
            })
            if ($ordered.Count -eq 0) { continue }
            $latest = $ordered[0]
            $reviewer = [string]$latest.user.login
            if ($latest.state -cne 'APPROVED' -or
                [string]$latest.commit_id -cne $headSha -or
                $reviewer.ToLowerInvariant() -cin $excludedIdentities) {
                continue
            }
            $submittedAt = ConvertTo-StrictTimestamp ([string]$latest.submitted_at) 'Approval submission timestamp'
            if ($submittedAt -lt $headCommitDate -or $submittedAt -gt $mergedAt) {
                continue
            }
            return [pscustomobject]@{
                PullRequestNumber = [string]$pull.number
                PullRequestHeadSha = $headSha
                IndependentReviewer = $reviewer
                IntegrationActor = $mergeActor
            }
        }
    }
    throw 'The exact source commit has no merged-main PR with a fresh, non-dismissed approval from an independent identity.'
}

function Assert-SourceEligibility([object]$State, [string]$Sha) {
    if (-not $Sha) { $Sha = [string]$State.default_branch_sha }
    if ($State.repository.full_name -cne 'Snidget-lab/heat-toolkit' -or
        $State.repository.private -ne $true -or
        $State.repository.default_branch -cne 'main') {
        throw 'Release source must be the private Snidget-lab/heat-toolkit repository with default branch main.'
    }
    if ($State.main_branch.name -cne 'main' -or
        [string]$State.default_branch_sha -cne $Sha -or
        [string]$State.main_branch.commit.sha -cne $Sha) {
        throw 'Source main moved after preflight or the requested SHA is not its exact current HEAD; obtain a fresh candidate.'
    }
    if ($Sha -cnotmatch '^[0-9a-f]{40}$') {
        throw 'Source SHA must be one full lowercase 40-character commit ID.'
    }

    Assert-BuyerFeedBinding $State
    $pullRequestAdmission = Assert-IndependentMergedPullRequest $State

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
    $createdAt = ConvertTo-StrictTimestamp ([string]$run.created_at) 'Exact source workflow run creation timestamp'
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

    if ([string]$run.id -cnotmatch '^[1-9][0-9]{0,18}\z' -or
        [string]$run.run_attempt -cnotmatch '^[1-9][0-9]{0,5}\z') {
        throw 'The exact source run ID or attempt is missing or noncanonical.'
    }
    $expectedArtifactName = "heat3-private-source-candidate-$Sha-run-$($run.id)-attempt-$($run.run_attempt)"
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
        [string]$artifact.workflow_run.head_branch -cne 'main' -or
        ($artifact.workflow_run.PSObject.Properties.Name -contains 'run_attempt' -and
            ([string]$artifact.workflow_run.run_attempt -cnotmatch '^[1-9][0-9]{0,5}\z' -or
                [int]$artifact.workflow_run.run_attempt -ne [int]$run.run_attempt))) {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run, attempt and SHA.'
    }

    Write-Host 'Source release admission and exact artifact: PASS. No-Team compensating control; not native branch protection.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
        SourcePullRequestNumber = [string]$pullRequestAdmission.PullRequestNumber
        SourcePullRequestHeadSha = [string]$pullRequestAdmission.PullRequestHeadSha
        IndependentReviewer = [string]$pullRequestAdmission.IndependentReviewer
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
        return Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
    } catch {
        throw "A required GitHub source API read failed for '$Path'; release admission is closed."
    }
}
function Get-GitHubPages([string]$Path) {
    $items = [Collections.Generic.List[object]]::new()
    for ($page = 1; $page -le 100; $page++) {
        $response = Get-GitHubJson "$Path?per_page=100&page=$page"
        $pageItems = @($response | Where-Object { $null -ne $_ })
        foreach ($item in $pageItems) { $items.Add($item) }
        if ($pageItems.Count -lt 100) { return @($items.ToArray()) }
    }
    throw "GitHub pagination exceeded the safe limit for '$Path'."
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
if ($defaultBranch -cne 'main') { throw 'Private source default branch must remain main.' }
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
$defaultBranchSha = [string]$branchState.commit.sha
if (-not $SourceSha) { $SourceSha = $defaultBranchSha }
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'The requested source SHA is not a full lowercase commit ID.' }
$encodedSha = [Uri]::EscapeDataString($SourceSha)

$sourceCommit = Get-GitHubJson "repos/$Repository/commits/$encodedSha"
$metadataResponse = Get-GitHubJson "repos/$Repository/contents/tools/release/installer-product-metadata.json?ref=$encodedSha"
if ($metadataResponse.encoding -cne 'base64' -or [string]::IsNullOrWhiteSpace([string]$metadataResponse.content)) {
    throw 'Source installer metadata could not be read as canonical base64 content.'
}
$metadataText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$metadataResponse.content))
$metadata = $metadataText | ConvertFrom-Json -ErrorAction Stop
$updateDestination = [string]$metadata.products.buyer.release.updateDestination

$associatedPulls = Get-GitHubPages "repos/$Repository/commits/$encodedSha/pulls"
$pullRequestAdmissions = [Collections.Generic.List[object]]::new()
foreach ($association in $associatedPulls) {
    if ([int]$association.number -le 0) { throw 'GitHub returned an inconclusive commit-to-pull-request association.' }
    $pull = Get-GitHubJson "repos/$Repository/pulls/$($association.number)"
    if ($pull.state -cne 'closed' -or -not $pull.merged_at -or $pull.base.ref -cne 'main') { continue }
    $headSha = [string]$pull.head.sha
    if ($headSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Merged source PR has no full current head SHA.' }
    $headCommit = Get-GitHubJson "repos/$Repository/commits/$([Uri]::EscapeDataString($headSha))"
    $reviews = Get-GitHubPages "repos/$Repository/pulls/$($association.number)/reviews"
    $pullRequestAdmissions.Add([pscustomobject]@{
        pull_request = $pull
        head_commit = $headCommit
        reviews = @($reviews)
    })
}

$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq 'main' -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) { throw 'No exact-SHA push run of the canonical source workflow exists on main.' }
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
    default_branch_sha = $defaultBranchSha
    source_commit = $sourceCommit
    source_metadata = [pscustomobject]@{ update_destination = $updateDestination }
    buyer_feed = [pscustomobject]@{
        repository_name = $BuyerFeedRepository
        repository_full_name = "Snidget-lab/$BuyerFeedRepository"
        url = $BuyerFeedUrl
    }
    workflow_actor = [string]$env:GITHUB_ACTOR
    associated_pull_requests = @($pullRequestAdmissions.ToArray())
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
}
Assert-SourceEligibility -State $state -Sha $SourceSha
 -or [string]$run.run_attempt -cnotmatch '^[1-9][0-9]{0,5}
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
        [string]$artifact.workflow_run.head_branch -cne 'main' -or
        ($artifact.workflow_run.run_attempt -and [int]$artifact.workflow_run.run_attempt -ne [int]$run.run_attempt)) {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run, attempt and SHA.'
    }

    Write-Host 'Source release admission and exact artifact: PASS. No-Team compensating control; not native branch protection.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
        SourcePullRequestNumber = [string]$pullRequestAdmission.PullRequestNumber
        SourcePullRequestHeadSha = [string]$pullRequestAdmission.PullRequestHeadSha
        IndependentReviewer = [string]$pullRequestAdmission.IndependentReviewer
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
        return Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
    } catch {
        throw "A required GitHub source API read failed for '$Path'; release admission is closed."
    }
}
function Get-GitHubPages([string]$Path) {
    $items = [Collections.Generic.List[object]]::new()
    for ($page = 1; $page -le 100; $page++) {
        $response = Get-GitHubJson "$Path?per_page=100&page=$page"
        $pageItems = @($response | Where-Object { $null -ne $_ })
        foreach ($item in $pageItems) { $items.Add($item) }
        if ($pageItems.Count -lt 100) { return @($items.ToArray()) }
    }
    throw "GitHub pagination exceeded the safe limit for '$Path'."
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
if ($defaultBranch -cne 'main') { throw 'Private source default branch must remain main.' }
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
$defaultBranchSha = [string]$branchState.commit.sha
if (-not $SourceSha) { $SourceSha = $defaultBranchSha }
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'The requested source SHA is not a full lowercase commit ID.' }
$encodedSha = [Uri]::EscapeDataString($SourceSha)

$sourceCommit = Get-GitHubJson "repos/$Repository/commits/$encodedSha"
$metadataResponse = Get-GitHubJson "repos/$Repository/contents/tools/release/installer-product-metadata.json?ref=$encodedSha"
if ($metadataResponse.encoding -cne 'base64' -or [string]::IsNullOrWhiteSpace([string]$metadataResponse.content)) {
    throw 'Source installer metadata could not be read as canonical base64 content.'
}
$metadataText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$metadataResponse.content))
$metadata = $metadataText | ConvertFrom-Json -ErrorAction Stop
$updateDestination = [string]$metadata.products.buyer.release.updateDestination

$associatedPulls = Get-GitHubPages "repos/$Repository/commits/$encodedSha/pulls"
$pullRequestAdmissions = [Collections.Generic.List[object]]::new()
foreach ($association in $associatedPulls) {
    if ([int]$association.number -le 0) { throw 'GitHub returned an inconclusive commit-to-pull-request association.' }
    $pull = Get-GitHubJson "repos/$Repository/pulls/$($association.number)"
    if ($pull.state -cne 'closed' -or -not $pull.merged_at -or $pull.base.ref -cne 'main') { continue }
    $headSha = [string]$pull.head.sha
    if ($headSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Merged source PR has no full current head SHA.' }
    $headCommit = Get-GitHubJson "repos/$Repository/commits/$([Uri]::EscapeDataString($headSha))"
    $reviews = Get-GitHubPages "repos/$Repository/pulls/$($association.number)/reviews"
    $pullRequestAdmissions.Add([pscustomobject]@{
        pull_request = $pull
        head_commit = $headCommit
        reviews = @($reviews)
    })
}

$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq 'main' -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) { throw 'No exact-SHA push run of the canonical source workflow exists on main.' }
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
    default_branch_sha = $defaultBranchSha
    source_commit = $sourceCommit
    source_metadata = [pscustomobject]@{ update_destination = $updateDestination }
    buyer_feed = [pscustomobject]@{
        repository_name = $BuyerFeedRepository
        repository_full_name = "Snidget-lab/$BuyerFeedRepository"
        url = $BuyerFeedUrl
    }
    workflow_actor = [string]$env:GITHUB_ACTOR
    associated_pull_requests = @($pullRequestAdmissions.ToArray())
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
}
Assert-SourceEligibility -State $state -Sha $SourceSha
) {
        throw 'The exact source run ID or attempt is missing or noncanonical.'
    }
    $expectedArtifactName = "heat3-private-source-candidate-$Sha-run-$($run.id)-attempt-$($run.run_attempt)"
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
        [string]$artifact.workflow_run.head_branch -cne 'main' -or
        ($artifact.workflow_run.run_attempt -and [int]$artifact.workflow_run.run_attempt -ne [int]$run.run_attempt)) {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run, attempt and SHA.'
    }

    Write-Host 'Source release admission and exact artifact: PASS. No-Team compensating control; not native branch protection.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
        SourcePullRequestNumber = [string]$pullRequestAdmission.PullRequestNumber
        SourcePullRequestHeadSha = [string]$pullRequestAdmission.PullRequestHeadSha
        IndependentReviewer = [string]$pullRequestAdmission.IndependentReviewer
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
        return Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
    } catch {
        throw "A required GitHub source API read failed for '$Path'; release admission is closed."
    }
}
function Get-GitHubPages([string]$Path) {
    $items = [Collections.Generic.List[object]]::new()
    for ($page = 1; $page -le 100; $page++) {
        $response = Get-GitHubJson "$Path?per_page=100&page=$page"
        $pageItems = @($response | Where-Object { $null -ne $_ })
        foreach ($item in $pageItems) { $items.Add($item) }
        if ($pageItems.Count -lt 100) { return @($items.ToArray()) }
    }
    throw "GitHub pagination exceeded the safe limit for '$Path'."
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
if ($defaultBranch -cne 'main') { throw 'Private source default branch must remain main.' }
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
$defaultBranchSha = [string]$branchState.commit.sha
if (-not $SourceSha) { $SourceSha = $defaultBranchSha }
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'The requested source SHA is not a full lowercase commit ID.' }
$encodedSha = [Uri]::EscapeDataString($SourceSha)

$sourceCommit = Get-GitHubJson "repos/$Repository/commits/$encodedSha"
$metadataResponse = Get-GitHubJson "repos/$Repository/contents/tools/release/installer-product-metadata.json?ref=$encodedSha"
if ($metadataResponse.encoding -cne 'base64' -or [string]::IsNullOrWhiteSpace([string]$metadataResponse.content)) {
    throw 'Source installer metadata could not be read as canonical base64 content.'
}
$metadataText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$metadataResponse.content))
$metadata = $metadataText | ConvertFrom-Json -ErrorAction Stop
$updateDestination = [string]$metadata.products.buyer.release.updateDestination

$associatedPulls = Get-GitHubPages "repos/$Repository/commits/$encodedSha/pulls"
$pullRequestAdmissions = [Collections.Generic.List[object]]::new()
foreach ($association in $associatedPulls) {
    if ([int]$association.number -le 0) { throw 'GitHub returned an inconclusive commit-to-pull-request association.' }
    $pull = Get-GitHubJson "repos/$Repository/pulls/$($association.number)"
    if ($pull.state -cne 'closed' -or -not $pull.merged_at -or $pull.base.ref -cne 'main') { continue }
    $headSha = [string]$pull.head.sha
    if ($headSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Merged source PR has no full current head SHA.' }
    $headCommit = Get-GitHubJson "repos/$Repository/commits/$([Uri]::EscapeDataString($headSha))"
    $reviews = Get-GitHubPages "repos/$Repository/pulls/$($association.number)/reviews"
    $pullRequestAdmissions.Add([pscustomobject]@{
        pull_request = $pull
        head_commit = $headCommit
        reviews = @($reviews)
    })
}

$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq 'main' -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) { throw 'No exact-SHA push run of the canonical source workflow exists on main.' }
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
    default_branch_sha = $defaultBranchSha
    source_commit = $sourceCommit
    source_metadata = [pscustomobject]@{ update_destination = $updateDestination }
    buyer_feed = [pscustomobject]@{
        repository_name = $BuyerFeedRepository
        repository_full_name = "Snidget-lab/$BuyerFeedRepository"
        url = $BuyerFeedUrl
    }
    workflow_actor = [string]$env:GITHUB_ACTOR
    associated_pull_requests = @($pullRequestAdmissions.ToArray())
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
}
Assert-SourceEligibility -State $state -Sha $SourceSha
 -or
                [int]$artifact.workflow_run.run_attempt -ne [int]$run.run_attempt))) {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run, attempt and SHA.'
    }

    Write-Host 'Source release admission and exact artifact: PASS. No-Team compensating control; not native branch protection.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
        SourcePullRequestNumber = [string]$pullRequestAdmission.PullRequestNumber
        SourcePullRequestHeadSha = [string]$pullRequestAdmission.PullRequestHeadSha
        IndependentReviewer = [string]$pullRequestAdmission.IndependentReviewer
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
        return Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
    } catch {
        throw "A required GitHub source API read failed for '$Path'; release admission is closed."
    }
}
function Get-GitHubPages([string]$Path) {
    $items = [Collections.Generic.List[object]]::new()
    for ($page = 1; $page -le 100; $page++) {
        $response = Get-GitHubJson "$Path?per_page=100&page=$page"
        $pageItems = @($response | Where-Object { $null -ne $_ })
        foreach ($item in $pageItems) { $items.Add($item) }
        if ($pageItems.Count -lt 100) { return @($items.ToArray()) }
    }
    throw "GitHub pagination exceeded the safe limit for '$Path'."
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
if ($defaultBranch -cne 'main') { throw 'Private source default branch must remain main.' }
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
$defaultBranchSha = [string]$branchState.commit.sha
if (-not $SourceSha) { $SourceSha = $defaultBranchSha }
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'The requested source SHA is not a full lowercase commit ID.' }
$encodedSha = [Uri]::EscapeDataString($SourceSha)

$sourceCommit = Get-GitHubJson "repos/$Repository/commits/$encodedSha"
$metadataResponse = Get-GitHubJson "repos/$Repository/contents/tools/release/installer-product-metadata.json?ref=$encodedSha"
if ($metadataResponse.encoding -cne 'base64' -or [string]::IsNullOrWhiteSpace([string]$metadataResponse.content)) {
    throw 'Source installer metadata could not be read as canonical base64 content.'
}
$metadataText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$metadataResponse.content))
$metadata = $metadataText | ConvertFrom-Json -ErrorAction Stop
$updateDestination = [string]$metadata.products.buyer.release.updateDestination

$associatedPulls = Get-GitHubPages "repos/$Repository/commits/$encodedSha/pulls"
$pullRequestAdmissions = [Collections.Generic.List[object]]::new()
foreach ($association in $associatedPulls) {
    if ([int]$association.number -le 0) { throw 'GitHub returned an inconclusive commit-to-pull-request association.' }
    $pull = Get-GitHubJson "repos/$Repository/pulls/$($association.number)"
    if ($pull.state -cne 'closed' -or -not $pull.merged_at -or $pull.base.ref -cne 'main') { continue }
    $headSha = [string]$pull.head.sha
    if ($headSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Merged source PR has no full current head SHA.' }
    $headCommit = Get-GitHubJson "repos/$Repository/commits/$([Uri]::EscapeDataString($headSha))"
    $reviews = Get-GitHubPages "repos/$Repository/pulls/$($association.number)/reviews"
    $pullRequestAdmissions.Add([pscustomobject]@{
        pull_request = $pull
        head_commit = $headCommit
        reviews = @($reviews)
    })
}

$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq 'main' -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) { throw 'No exact-SHA push run of the canonical source workflow exists on main.' }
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
    default_branch_sha = $defaultBranchSha
    source_commit = $sourceCommit
    source_metadata = [pscustomobject]@{ update_destination = $updateDestination }
    buyer_feed = [pscustomobject]@{
        repository_name = $BuyerFeedRepository
        repository_full_name = "Snidget-lab/$BuyerFeedRepository"
        url = $BuyerFeedUrl
    }
    workflow_actor = [string]$env:GITHUB_ACTOR
    associated_pull_requests = @($pullRequestAdmissions.ToArray())
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
}
Assert-SourceEligibility -State $state -Sha $SourceSha
 -or [string]$run.run_attempt -cnotmatch '^[1-9][0-9]{0,5}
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
        [string]$artifact.workflow_run.head_branch -cne 'main' -or
        ($artifact.workflow_run.run_attempt -and [int]$artifact.workflow_run.run_attempt -ne [int]$run.run_attempt)) {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run, attempt and SHA.'
    }

    Write-Host 'Source release admission and exact artifact: PASS. No-Team compensating control; not native branch protection.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
        SourcePullRequestNumber = [string]$pullRequestAdmission.PullRequestNumber
        SourcePullRequestHeadSha = [string]$pullRequestAdmission.PullRequestHeadSha
        IndependentReviewer = [string]$pullRequestAdmission.IndependentReviewer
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
        return Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
    } catch {
        throw "A required GitHub source API read failed for '$Path'; release admission is closed."
    }
}
function Get-GitHubPages([string]$Path) {
    $items = [Collections.Generic.List[object]]::new()
    for ($page = 1; $page -le 100; $page++) {
        $response = Get-GitHubJson "$Path?per_page=100&page=$page"
        $pageItems = @($response | Where-Object { $null -ne $_ })
        foreach ($item in $pageItems) { $items.Add($item) }
        if ($pageItems.Count -lt 100) { return @($items.ToArray()) }
    }
    throw "GitHub pagination exceeded the safe limit for '$Path'."
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
if ($defaultBranch -cne 'main') { throw 'Private source default branch must remain main.' }
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
$defaultBranchSha = [string]$branchState.commit.sha
if (-not $SourceSha) { $SourceSha = $defaultBranchSha }
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'The requested source SHA is not a full lowercase commit ID.' }
$encodedSha = [Uri]::EscapeDataString($SourceSha)

$sourceCommit = Get-GitHubJson "repos/$Repository/commits/$encodedSha"
$metadataResponse = Get-GitHubJson "repos/$Repository/contents/tools/release/installer-product-metadata.json?ref=$encodedSha"
if ($metadataResponse.encoding -cne 'base64' -or [string]::IsNullOrWhiteSpace([string]$metadataResponse.content)) {
    throw 'Source installer metadata could not be read as canonical base64 content.'
}
$metadataText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$metadataResponse.content))
$metadata = $metadataText | ConvertFrom-Json -ErrorAction Stop
$updateDestination = [string]$metadata.products.buyer.release.updateDestination

$associatedPulls = Get-GitHubPages "repos/$Repository/commits/$encodedSha/pulls"
$pullRequestAdmissions = [Collections.Generic.List[object]]::new()
foreach ($association in $associatedPulls) {
    if ([int]$association.number -le 0) { throw 'GitHub returned an inconclusive commit-to-pull-request association.' }
    $pull = Get-GitHubJson "repos/$Repository/pulls/$($association.number)"
    if ($pull.state -cne 'closed' -or -not $pull.merged_at -or $pull.base.ref -cne 'main') { continue }
    $headSha = [string]$pull.head.sha
    if ($headSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Merged source PR has no full current head SHA.' }
    $headCommit = Get-GitHubJson "repos/$Repository/commits/$([Uri]::EscapeDataString($headSha))"
    $reviews = Get-GitHubPages "repos/$Repository/pulls/$($association.number)/reviews"
    $pullRequestAdmissions.Add([pscustomobject]@{
        pull_request = $pull
        head_commit = $headCommit
        reviews = @($reviews)
    })
}

$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq 'main' -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) { throw 'No exact-SHA push run of the canonical source workflow exists on main.' }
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
    default_branch_sha = $defaultBranchSha
    source_commit = $sourceCommit
    source_metadata = [pscustomobject]@{ update_destination = $updateDestination }
    buyer_feed = [pscustomobject]@{
        repository_name = $BuyerFeedRepository
        repository_full_name = "Snidget-lab/$BuyerFeedRepository"
        url = $BuyerFeedUrl
    }
    workflow_actor = [string]$env:GITHUB_ACTOR
    associated_pull_requests = @($pullRequestAdmissions.ToArray())
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
}
Assert-SourceEligibility -State $state -Sha $SourceSha
) {
        throw 'The exact source run ID or attempt is missing or noncanonical.'
    }
    $expectedArtifactName = "heat3-private-source-candidate-$Sha-run-$($run.id)-attempt-$($run.run_attempt)"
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
        [string]$artifact.workflow_run.head_branch -cne 'main' -or
        ($artifact.workflow_run.run_attempt -and [int]$artifact.workflow_run.run_attempt -ne [int]$run.run_attempt)) {
        throw 'The private source candidate artifact is expired or is not bound to the exact eligible source run, attempt and SHA.'
    }

    Write-Host 'Source release admission and exact artifact: PASS. No-Team compensating control; not native branch protection.'
    return [pscustomobject]@{
        SourceSha = $Sha
        SourceRunId = [string]$run.id
        SourceRunAttempt = [string]$run.run_attempt
        ArchiveDate = $archiveDate
        ArtifactId = [string]$artifact.id
        ArtifactName = [string]$artifact.name
        ArtifactDigest = [string]$artifact.digest
        SourcePullRequestNumber = [string]$pullRequestAdmission.PullRequestNumber
        SourcePullRequestHeadSha = [string]$pullRequestAdmission.PullRequestHeadSha
        IndependentReviewer = [string]$pullRequestAdmission.IndependentReviewer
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
        return Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $headers
    } catch {
        throw "A required GitHub source API read failed for '$Path'; release admission is closed."
    }
}
function Get-GitHubPages([string]$Path) {
    $items = [Collections.Generic.List[object]]::new()
    for ($page = 1; $page -le 100; $page++) {
        $response = Get-GitHubJson "$Path?per_page=100&page=$page"
        $pageItems = @($response | Where-Object { $null -ne $_ })
        foreach ($item in $pageItems) { $items.Add($item) }
        if ($pageItems.Count -lt 100) { return @($items.ToArray()) }
    }
    throw "GitHub pagination exceeded the safe limit for '$Path'."
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$defaultBranch = [string]$repositoryState.default_branch
if ($defaultBranch -cne 'main') { throw 'Private source default branch must remain main.' }
$branchState = Get-GitHubJson "repos/$Repository/branches/$([Uri]::EscapeDataString($defaultBranch))"
$defaultBranchSha = [string]$branchState.commit.sha
if (-not $SourceSha) { $SourceSha = $defaultBranchSha }
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'The requested source SHA is not a full lowercase commit ID.' }
$encodedSha = [Uri]::EscapeDataString($SourceSha)

$sourceCommit = Get-GitHubJson "repos/$Repository/commits/$encodedSha"
$metadataResponse = Get-GitHubJson "repos/$Repository/contents/tools/release/installer-product-metadata.json?ref=$encodedSha"
if ($metadataResponse.encoding -cne 'base64' -or [string]::IsNullOrWhiteSpace([string]$metadataResponse.content)) {
    throw 'Source installer metadata could not be read as canonical base64 content.'
}
$metadataText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$metadataResponse.content))
$metadata = $metadataText | ConvertFrom-Json -ErrorAction Stop
$updateDestination = [string]$metadata.products.buyer.release.updateDestination

$associatedPulls = Get-GitHubPages "repos/$Repository/commits/$encodedSha/pulls"
$pullRequestAdmissions = [Collections.Generic.List[object]]::new()
foreach ($association in $associatedPulls) {
    if ([int]$association.number -le 0) { throw 'GitHub returned an inconclusive commit-to-pull-request association.' }
    $pull = Get-GitHubJson "repos/$Repository/pulls/$($association.number)"
    if ($pull.state -cne 'closed' -or -not $pull.merged_at -or $pull.base.ref -cne 'main') { continue }
    $headSha = [string]$pull.head.sha
    if ($headSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Merged source PR has no full current head SHA.' }
    $headCommit = Get-GitHubJson "repos/$Repository/commits/$([Uri]::EscapeDataString($headSha))"
    $reviews = Get-GitHubPages "repos/$Repository/pulls/$($association.number)/reviews"
    $pullRequestAdmissions.Add([pscustomobject]@{
        pull_request = $pull
        head_commit = $headCommit
        reviews = @($reviews)
    })
}

$runsResponse = Get-GitHubJson "repos/$Repository/actions/runs?head_sha=$encodedSha&event=push&per_page=100"
$workflowRuns = @($runsResponse.workflow_runs)
$matchingRuns = @($workflowRuns | Where-Object {
    $_.head_sha -ceq $SourceSha -and $_.head_branch -ceq 'main' -and
    $_.event -ceq 'push' -and $_.path -ceq '.github/workflows/rust.yml'
} | Sort-Object -Property @{ Expression = { [long]$_.run_number }; Descending = $true }, @{ Expression = { [int]$_.run_attempt }; Descending = $true }, @{ Expression = { [string]$_.updated_at }; Descending = $true })
if ($matchingRuns.Count -eq 0) { throw 'No exact-SHA push run of the canonical source workflow exists on main.' }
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
    default_branch_sha = $defaultBranchSha
    source_commit = $sourceCommit
    source_metadata = [pscustomobject]@{ update_destination = $updateDestination }
    buyer_feed = [pscustomobject]@{
        repository_name = $BuyerFeedRepository
        repository_full_name = "Snidget-lab/$BuyerFeedRepository"
        url = $BuyerFeedUrl
    }
    workflow_actor = [string]$env:GITHUB_ACTOR
    associated_pull_requests = @($pullRequestAdmissions.ToArray())
    workflow_runs = $workflowRuns
    jobs = @($jobsResponse.jobs)
    artifacts = @($artifacts.ToArray())
}
Assert-SourceEligibility -State $state -Sha $SourceSha
