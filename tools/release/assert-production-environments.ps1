param([string]$FixturePath)

$ErrorActionPreference = 'Stop'
$repository = 'Snidget-lab/releases'
$requiredCoordinatorCheck = 'Test coordinator release tooling on Windows'
$requiredCoordinatorIntegrationId = 15368 # GitHub Actions, verified from the canonical check run

function Assert-BuyerFeedConfiguration([object]$State) {
    $feed = $State.buyer_feed
    if ($null -eq $feed -or $feed.repository_name -cne 'releases' -or
        $feed.repository.full_name -cne 'Snidget-lab/releases' -or
        $feed.repository.private -ne $false -or $feed.repository.archived -ne $false -or
        $feed.repository.default_branch -cne 'main' -or
        $feed.url -cne 'https://github.com/Snidget-lab/releases/releases/') {
        throw 'Buyer destination must be the exact shared public coordinator/release feed on main.'
    }
    if ([string]$State.coordinator_sha -cnotmatch '^[0-9a-f]{40}$' -or
        $feed.main.name -cne 'main' -or
        [string]$feed.main.commit.sha -cne [string]$State.coordinator_sha) {
        throw 'Public coordinator main must match the exact preflighted commit.'
    }
    # The repository intentionally contains shared coordinator tooling and may
    # have development branches. A tree shape is not a confidentiality proof.
    # Confidentiality migration remains a separate mandatory release gate.
}

function Assert-ReleaseConfiguration([object]$State) {
    if ($State.repository.full_name -cne $repository -or
        $State.repository.private -ne $false -or
        $State.repository.archived -ne $false -or
        $State.repository.default_branch -cne 'main') {
        throw 'Snidget-lab/releases must remain the public coordinator repository on main.'
    }

    $rulesets = @($State.rulesets)
    $mainRuleset = @($rulesets | Where-Object { $_.name -ceq 'Protect shared release repository main' })
    $tagRuleset = @($rulesets | Where-Object { $_.name -ceq 'Protect product version tags' })
    if ($mainRuleset.Count -ne 1 -or $mainRuleset[0].enforcement -cne 'active' -or
        $tagRuleset.Count -ne 1 -or $tagRuleset[0].enforcement -cne 'active') {
        throw 'Coordinator main and product-version tag rulesets must remain active.'
    }
    if (@($mainRuleset[0].conditions.ref_name.include | Where-Object { $_ -ceq 'refs/heads/main' }).Count -ne 1) {
        throw 'Coordinator main ruleset must target refs/heads/main.'
    }
    $mainRules = @($mainRuleset[0].rules)
    if (@($mainRules | Where-Object { $_.type -ceq 'deletion' }).Count -ne 1 -or
        @($mainRules | Where-Object { $_.type -ceq 'non_fast_forward' }).Count -ne 1) {
        throw 'Coordinator main must retain deletion and non-fast-forward protection.'
    }
    $pullRules = @($mainRules | Where-Object { $_.type -ceq 'pull_request' })
    if ($pullRules.Count -ne 1 -or
        [int]$pullRules[0].parameters.required_approving_review_count -lt 1 -or
        $pullRules[0].parameters.dismiss_stale_reviews_on_push -ne $true) {
        throw 'Coordinator main must require a fresh pull-request approval.'
    }
    $statusRules = @($mainRules | Where-Object { $_.type -ceq 'required_status_checks' })
    if ($statusRules.Count -ne 1 -or
        $statusRules[0].parameters.strict_required_status_checks_policy -ne $true) {
        throw 'Coordinator main ruleset must require strict up-to-date status checks.'
    }
    $canonicalChecks = @($statusRules[0].parameters.required_status_checks | Where-Object {
        $_.context -ceq $requiredCoordinatorCheck
    })
    if ($canonicalChecks.Count -ne 1 -or
        $canonicalChecks[0].integration_id -ne $requiredCoordinatorIntegrationId) {
        throw "Coordinator main ruleset must require the exact status check '$requiredCoordinatorCheck' from GitHub Actions (integration ID $requiredCoordinatorIntegrationId)."
    }
    $tagPatterns = @($tagRuleset[0].conditions.ref_name.include)
    if (@($tagPatterns | Where-Object { $_ -cin @('refs/tags/heat3-v*', 'refs/tags/*-v*') }).Count -lt 1) {
        throw 'Coordinator product-version tag ruleset must protect heat3-v* tags, explicitly or through the existing broader *-v* pattern.'
    }
    $tagRules = @($tagRuleset[0].rules)
    if (@($tagRules | Where-Object { $_.type -ceq 'deletion' }).Count -ne 1 -or
        @($tagRules | Where-Object { $_.type -ceq 'update' }).Count -ne 1) {
        throw 'Coordinator product-version tag ruleset must retain update and deletion protection.'
    }

    foreach ($name in @('production-sign','production-publish')) {
        $environment = $State.environments.$name
        if ($null -eq $environment) { throw "Required production environment '$name' is missing." }
        $reviewRules = @($environment.protection_rules | Where-Object { $_.type -ceq 'required_reviewers' })
        if ($reviewRules.Count -ne 1) { throw "Environment '$name' must require eligible reviewers." }
        $reviewers = @($reviewRules[0].reviewers)
        # GitHub GET environment returns { type, reviewer: { id, ... } }.
        # Reject malformed identities before counting distinct configured reviewers.
        $reviewerKeys = @(foreach ($entry in $reviewers) {
            $id = $entry.reviewer.id
            if ($entry.type -cnotin @('User', 'Team') -or
                ($id -isnot [int] -and $id -isnot [long]) -or $id -le 0) {
                throw "Environment '$name' contains an invalid reviewer identity."
            }
            "$($entry.type):$id"
        })
        $reviewerKeys = @($reviewerKeys | Sort-Object -Unique)
        if ($reviewerKeys.Count -lt 2) {
            throw "Environment '$name' needs at least two eligible reviewer identities; one independent approval is required per deployment."
        }
        if ($reviewRules[0].prevent_self_review -ne $true) {
            throw "Environment '$name' must prevent self-review."
        }
        if ($environment.can_admins_bypass -ne $false) {
            throw "Environment '$name' must disable administrator bypass."
        }
        if ($environment.deployment_branch_policy.protected_branches -ne $false -or
            $environment.deployment_branch_policy.custom_branch_policies -ne $true) {
            throw "Environment '$name' must restrict deployments to the explicit main branch policy."
        }
        $policies = @($State.environment_branch_policies.$name)
        if ($policies.Count -ne 1 -or $policies[0].type -cne 'branch' -or $policies[0].name -cne 'main') {
            throw "Environment '$name' must allow deployments only from main."
        }
    }

    $sourceRead = $State.environments.'source-read'
    if ($null -eq $sourceRead -or
        $sourceRead.can_admins_bypass -ne $false -or
        $sourceRead.deployment_branch_policy.protected_branches -ne $false -or
        $sourceRead.deployment_branch_policy.custom_branch_policies -ne $true) {
        throw 'The source-read environment must restrict its read-only App token to main and disable administrator bypass.'
    }
    $sourcePolicies = @($State.environment_branch_policies.'source-read')
    if ($sourcePolicies.Count -ne 1 -or $sourcePolicies[0].type -cne 'branch' -or $sourcePolicies[0].name -cne 'main') {
        throw 'The source-read environment must allow only main.'
    }

    Assert-BuyerFeedConfiguration $State
}

if ($FixturePath) {
    $fixture = Get-Content -LiteralPath $FixturePath -Raw | ConvertFrom-Json -Depth 30
    Assert-ReleaseConfiguration $fixture
    Write-Host 'Coordinator protections and shared public release feed fixture: PASS.'
    return
}

# Temporary fail-closed migration hold: the legacy live route is not authorized
# for a shared coordinator/feed. Credential-free fixtures remain executable.
throw 'Live production preflight is on hold pending reviewed shared-feed confidentiality migration.'

if ([string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
    throw 'A read token is required to verify coordinator rulesets and deployment environments.'
}
$headers = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
    Authorization = "Bearer $env:GITHUB_TOKEN"
}
$publicHeaders = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
}
$api = 'https://api.github.com'
function Get-GitHubJson([string]$Path, [switch]$Anonymous) {
    $requestHeaders = if ($Anonymous) { $publicHeaders } else { $headers }
    try {
        return Invoke-RestMethod -Method Get -Uri "$api/$Path" -Headers $requestHeaders
    } catch {
        throw "A required coordinator configuration read failed for '$Path'; production release is closed."
    }
}

$repositoryState = Get-GitHubJson "repos/$repository"
$rulesetSummaries = Get-GitHubJson "repos/$repository/rulesets?per_page=100"
$rulesets = foreach ($summary in @($rulesetSummaries)) {
    Get-GitHubJson "repos/$repository/rulesets/$($summary.id)"
}
$environments = @{}
$environmentBranchPolicies = @{}
foreach ($name in @('production-sign','production-publish','source-read')) {
    $environment = Get-GitHubJson "repos/$repository/environments/$name"
    $policies = Get-GitHubJson "repos/$repository/environments/$name/deployment-branch-policies?per_page=100"
    $environments[$name] = $environment
    $environmentBranchPolicies[$name] = @($policies.branch_policies)
}

$buyerName = [string]$env:HEAT3_BUYER_FEED_REPOSITORY
$buyerUrl = [string]$env:HEAT3_BUYER_FEED_URL
if ($buyerName -cne 'releases' -or $buyerUrl -cne 'https://github.com/Snidget-lab/releases/releases/') {
    throw 'Configure the approved shared public releases repository and canonical URL.'
}
$buyerRepository = Get-GitHubJson "repos/$repository" -Anonymous
$buyerMain = Get-GitHubJson "repos/$repository/branches/main" -Anonymous
$state = [pscustomobject]@{
    repository = $repositoryState
    coordinator_sha = [string]$env:GITHUB_SHA
    rulesets = @($rulesets)
    environments = $environments
    environment_branch_policies = $environmentBranchPolicies
    buyer_feed = [pscustomobject]@{
        repository_name = $buyerName
        repository = $buyerRepository
        url = $buyerUrl
        main = $buyerMain
    }
}
Assert-ReleaseConfiguration $state
Write-Host 'Coordinator protections and shared public release feed: PASS.'
