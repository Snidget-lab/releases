param(
    [string]$Repository = 'Snidget-lab/releases',
    [string]$ApiRoot = 'https://api.github.com',
    [string]$FixturePath,
    [object]$FixtureState
)

$ErrorActionPreference = 'Stop'

function Assert-RuleSet([object[]]$RuleSets, [string]$Name, [string]$Target, [string]$RefName) {
    $matches = @($RuleSets | Where-Object { $_.name -ceq $Name })
    if ($matches.Count -ne 1) { throw "Required ruleset '$Name' is missing or duplicated." }
    $ruleSet = $matches[0]
    if ($ruleSet.target -cne $Target -or $ruleSet.enforcement -cne 'active') {
        throw "Ruleset '$Name' must actively protect target '$Target'."
    }
    $includes = @($ruleSet.conditions.ref_name.include)
    if ($includes.Count -ne 1 -or $includes[0] -cne $RefName -or @($ruleSet.conditions.ref_name.exclude).Count -ne 0) {
        throw "Ruleset '$Name' must target only '$RefName'."
    }
    if (@($ruleSet.bypass_actors | Where-Object { $null -ne $_ }).Count -ne 0) {
        throw "Ruleset '$Name' must not have bypass actors."
    }
    return $ruleSet
}

function Assert-MainOnlyEnvironment([object]$Environment, [string]$Name) {
    if ($Environment.can_admins_bypass -ne $false) {
        throw "Environment '$Name' must forbid administrator bypass."
    }
    if (@($Environment.protection_rules | Where-Object { $_.type -cin @('required_reviewers', 'wait_timer') }).Count -ne 0) {
        throw "Environment '$Name' is read-only and must not wait for a manual approval or timer."
    }
    if ($Environment.deployment_branch_policy.custom_branch_policies -ne $true -or
        $Environment.deployment_branch_policy.protected_branches -ne $false) {
        throw "Environment '$Name' must use an explicit custom branch allowlist."
    }
    $branchPolicies = @($Environment.branch_policies)
    if ($branchPolicies.Count -ne 1 -or $branchPolicies[0].name -cne 'main' -or
        $branchPolicies[0].type -cne 'branch') {
        throw "Environment '$Name' must allow deployments only from branch main."
    }
}

function Assert-ReleaseConfiguration([object]$State) {
    if ($State.repository.full_name -cne 'Snidget-lab/releases' -or
        $State.repository.private -ne $false -or
        $State.repository.default_branch -cne 'main') {
        throw 'The buyer release destination must be the public Snidget-lab/releases repository with default branch main.'
    }

    $mainRules = Assert-RuleSet -RuleSets @($State.rulesets) `
        -Name 'Protect shared release repository main' -Target 'branch' -RefName 'refs/heads/main'
    $pullRules = @($mainRules.rules | Where-Object { $_.type -ceq 'pull_request' })
    if ($pullRules.Count -ne 1 -or
        [int]$pullRules[0].parameters.required_approving_review_count -lt 1 -or
        $pullRules[0].parameters.dismiss_stale_reviews_on_push -ne $true -or
        $pullRules[0].parameters.require_last_push_approval -ne $true) {
        throw 'The main ruleset must require a fresh pull request approval and approval after the latest push.'
    }

    $tagRules = Assert-RuleSet -RuleSets @($State.rulesets) `
        -Name 'Protect product version tags' -Target 'tag' -RefName 'refs/tags/*-v*'
    $tagRuleTypes = @($tagRules.rules | ForEach-Object { $_.type })
    if ($tagRuleTypes -cnotcontains 'deletion' -or $tagRuleTypes -cnotcontains 'update') {
        throw 'Product version tags must reject both deletion and update.'
    }

    $sourceReadMatches = @($State.environments | Where-Object { $_.name -ceq 'source-read' })
    if ($sourceReadMatches.Count -ne 1) { throw "Read-only environment 'source-read' is missing or duplicated." }
    Assert-MainOnlyEnvironment -Environment $sourceReadMatches[0] -Name 'source-read'

    foreach ($name in @('production-sign', 'production-publish')) {
        $environmentMatches = @($State.environments | Where-Object { $_.name -ceq $name })
        if ($environmentMatches.Count -ne 1) { throw "Protected environment '$name' is missing or duplicated." }
        $environment = $environmentMatches[0]
        if ($environment.can_admins_bypass -ne $false) {
            throw "Environment '$name' must forbid administrator bypass."
        }
        $reviewRules = @($environment.protection_rules | Where-Object { $_.type -ceq 'required_reviewers' })
        $reviewerKeys = @($reviewRules[0].reviewers | Where-Object {
            $null -ne $_ -and $_.type -cin @('User', 'Team') -and [long]$_.id -gt 0
        } | ForEach-Object { "$($_.type):$($_.id)" } | Sort-Object -Unique)
        if ($reviewRules.Count -ne 1 -or
            $reviewRules[0].prevent_self_review -ne $true -or
            $reviewerKeys.Count -lt 2) {
            throw "Environment '$name' requires at least two distinct user or team reviewers and must prevent self-review."
        }
        if ($environment.deployment_branch_policy.custom_branch_policies -ne $true -or
            $environment.deployment_branch_policy.protected_branches -ne $false) {
            throw "Environment '$name' must use an explicit custom branch allowlist."
        }
        $branchPolicies = @($environment.branch_policies)
        if ($branchPolicies.Count -ne 1 -or
            $branchPolicies[0].name -cne 'main' -or
            $branchPolicies[0].type -cne 'branch') {
            throw "Environment '$name' must allow deployments only from branch main."
        }
    }
    Write-Output 'Production environment and release ruleset preflight: PASS. No secrets read; no release action performed.'
}

if ($FixtureState) {
    Assert-ReleaseConfiguration $FixtureState
    return
}
if ($FixturePath) {
    $state = Get-Content -LiteralPath $FixturePath -Raw | ConvertFrom-Json
    Assert-ReleaseConfiguration $state
    return
}

$headers = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
}
if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
    $headers.Authorization = "Bearer $env:GITHUB_TOKEN"
}
$root = $ApiRoot.TrimEnd('/')
$anonymousHeaders = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
}
function Get-GitHubJson([string]$Path, [switch]$Anonymous) {
    $requestHeaders = if ($Anonymous) { $anonymousHeaders } else { $headers }
    $response = Invoke-RestMethod -Method Get -Uri "$root/$Path" -Headers $requestHeaders
    return $response
}

$repositoryState = Get-GitHubJson "repos/$Repository"
$ruleSetSummaries = @(Get-GitHubJson "repos/$Repository/rulesets?per_page=100" -Anonymous)
$ruleSets = @($ruleSetSummaries | ForEach-Object { Get-GitHubJson "repos/$Repository/rulesets/$($_.id)" -Anonymous })
$environments = foreach ($name in @('source-read', 'production-sign', 'production-publish')) {
    $encoded = [Uri]::EscapeDataString($name)
    $environment = Get-GitHubJson "repos/$Repository/environments/$encoded"
    $branchResponse = Get-GitHubJson "repos/$Repository/environments/$encoded/deployment-branch-policies?per_page=100"
    $environment | Add-Member -NotePropertyName branch_policies -NotePropertyValue @($branchResponse.branch_policies) -Force
    $environment
}
$state = [pscustomobject]@{
    repository = $repositoryState
    rulesets = @($ruleSets)
    environments = @($environments)
}
Assert-ReleaseConfiguration $state
