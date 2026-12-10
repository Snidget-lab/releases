param([string]$FixturePath)

$ErrorActionPreference = 'Stop'
$repository = 'Snidget-lab/releases'
$requiredCoordinatorCheck = 'Test coordinator release tooling on Windows'
$requiredCoordinatorIntegrationId = 15368 # GitHub Actions, verified from the canonical check run

function Assert-BuyerFeedConfiguration([object]$State) {
    if ($null -eq $State.buyer_feed) {
        throw 'Buyer-only feed configuration is missing; production signing and publishing are closed.'
    }
    $repo = $State.buyer_feed.repository
    $repoName = [string]$State.buyer_feed.repository_name
    if ($repoName -cnotmatch '^[A-Za-z0-9._-]{1,100}$' -or
        $repoName.ToLowerInvariant() -cin @('releases', 'private-releases', 'heat-toolkit')) {
        throw 'Set HEAT3_BUYER_FEED_REPOSITORY to an owner-approved repository name separate from coordinator, source and archive.'
    }
    $expectedFullName = "Snidget-lab/$repoName"
    $expectedUrl = "https://github.com/$expectedFullName/releases/"
    if ([string]$repo.full_name -cne $expectedFullName -or
        $repo.private -ne $false -or
        $repo.archived -ne $false -or
        [string]$repo.default_branch -cne 'main' -or
        [string]$State.buyer_feed.url -cne $expectedUrl) {
        throw 'Configured buyer feed must be the exact separate public Snidget-lab repository, with main and its canonical GitHub Releases URL.'
    }
    $branches = @($State.buyer_feed.branches)
    if ($branches.Count -ne 1 -or [string]$branches[0].name -cne 'main') {
        throw 'Buyer-only feed must have exactly one Git branch, main.'
    }
    $tree = $State.buyer_feed.tree
    if ($tree.truncated -ne $false) {
        throw 'Buyer feed repository tree is truncated or inconclusive.'
    }
    $entries = @($tree.tree)
    $allowed = @('README.md','LICENSE','SECURITY.md')
    if ($entries.Count -ne 3) {
        throw 'Buyer feed repository must contain only README.md, LICENSE and SECURITY.md; release assets are stored as GitHub Release assets.'
    }
    foreach ($entry in $entries) {
        if ($entry.type -cne 'blob' -or [string]$entry.path -cnotin $allowed) {
            throw 'Buyer feed contains non-allowlisted repository content or coordinator tooling.'
        }
    }
    foreach ($path in $allowed) {
        if (@($entries | Where-Object { [string]$_.path -ceq $path }).Count -ne 1) {
            throw "Buyer feed is missing required minimal public file '$path'."
        }
    }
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
    Write-Host 'Coordinator protections and separate buyer-only feed fixture: PASS.'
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
if ([string]::IsNullOrWhiteSpace($buyerName) -or [string]::IsNullOrWhiteSpace($buyerUrl)) {
    throw 'Owner decision required: configure the exact public buyer-only repository name and release URL in HEAT3_BUYER_FEED_REPOSITORY and HEAT3_BUYER_FEED_URL. The coordinator is not a buyer feed.'
}
if ($buyerName -cnotmatch '^[A-Za-z0-9._-]{1,100}$') {
    throw 'HEAT3_BUYER_FEED_REPOSITORY must be a repository name within Snidget-lab.'
}
$buyerFullName = "Snidget-lab/$buyerName"
$buyerRepository = Get-GitHubJson "repos/$buyerFullName" -Anonymous
$buyerBranches = Get-GitHubJson "repos/$buyerFullName/branches?per_page=100" -Anonymous
$buyerMain = Get-GitHubJson "repos/$buyerFullName/branches/main" -Anonymous
$buyerTree = Get-GitHubJson "repos/$buyerFullName/git/trees/$($buyerMain.commit.sha)?recursive=1" -Anonymous
$state = [pscustomobject]@{
    repository = $repositoryState
    rulesets = @($rulesets)
    environments = $environments
    environment_branch_policies = $environmentBranchPolicies
    buyer_feed = [pscustomobject]@{
        repository_name = $buyerName
        repository = $buyerRepository
        url = $buyerUrl
        branches = @($buyerBranches)
        tree = $buyerTree
    }
}
Assert-ReleaseConfiguration $state
Write-Host 'Coordinator protections and separate buyer-only feed: PASS.'
