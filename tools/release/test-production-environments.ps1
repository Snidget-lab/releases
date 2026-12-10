$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'assert-production-environments.ps1'
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ("heat3-production-environments-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$fixturePath = Join-Path $temp 'fixture.json'

$reviewers = @(
    [pscustomobject]@{ type = 'User'; reviewer = [pscustomobject]@{ id = 1001; login = 'fixture-reviewer-1' } }
    [pscustomobject]@{ type = 'User'; reviewer = [pscustomobject]@{ id = 1002; login = 'fixture-reviewer-2' } }
)
$mainRules = @(
    [pscustomobject]@{ type = 'deletion' }
    [pscustomobject]@{ type = 'non_fast_forward' }
    [pscustomobject]@{
        type = 'pull_request'
        parameters = [pscustomobject]@{
            required_approving_review_count = 1
            dismiss_stale_reviews_on_push = $true
        }
    }
    [pscustomobject]@{
        type = 'required_status_checks'
        parameters = [pscustomobject]@{
            strict_required_status_checks_policy = $true
            required_status_checks = @([pscustomobject]@{
                context = 'Test coordinator release tooling on Windows'
                integration_id = 15368
            })
        }
    }
)
function New-EnvironmentFixture([string]$Name) {
    return [pscustomobject]@{
        protection_rules = @([pscustomobject]@{
            type = 'required_reviewers'
            reviewers = $reviewers
            prevent_self_review = $true
        })
        can_admins_bypass = $false
        deployment_branch_policy = [pscustomobject]@{
            protected_branches = $false
            custom_branch_policies = $true
        }
    }
}
$fixture = [pscustomobject]@{
    repository = [pscustomobject]@{
        full_name = 'Snidget-lab/releases'
        private = $false
        archived = $false
        default_branch = 'main'
    }
    rulesets = @(
        [pscustomobject]@{
            name = 'Protect shared release repository main'
            enforcement = 'active'
            conditions = [pscustomobject]@{ ref_name = [pscustomobject]@{ include = @('refs/heads/main') } }
            rules = $mainRules
        }
        [pscustomobject]@{
            name = 'Protect product version tags'
            enforcement = 'active'
            conditions = [pscustomobject]@{ ref_name = [pscustomobject]@{ include = @('refs/tags/*-v*') } }
            rules = @([pscustomobject]@{ type = 'deletion' },[pscustomobject]@{ type = 'update' })
        }
    )
    environments = @{
        'production-sign' = (New-EnvironmentFixture 'production-sign')
        'production-publish' = (New-EnvironmentFixture 'production-publish')
        'source-read' = [pscustomobject]@{
            protection_rules = @()
            can_admins_bypass = $false
            deployment_branch_policy = [pscustomobject]@{
                protected_branches = $false
                custom_branch_policies = $true
            }
        }
    }
    environment_branch_policies = @{
        'production-sign' = @([pscustomobject]@{ type = 'branch'; name = 'main' })
        'production-publish' = @([pscustomobject]@{ type = 'branch'; name = 'main' })
        'source-read' = @([pscustomobject]@{ type = 'branch'; name = 'main' })
    }
    buyer_feed = [pscustomobject]@{
        repository_name = 'heat3-buyer-fixture'
        repository = [pscustomobject]@{
            full_name = 'Snidget-lab/heat3-buyer-fixture'
            private = $false
            archived = $false
            default_branch = 'main'
        }
        url = 'https://github.com/Snidget-lab/heat3-buyer-fixture/releases/'
        branches = @([pscustomobject]@{ name = 'main' })
        tree = [pscustomobject]@{
            truncated = $false
            tree = @(
                [pscustomobject]@{ path = 'README.md'; type = 'blob' }
                [pscustomobject]@{ path = 'LICENSE'; type = 'blob' }
                [pscustomobject]@{ path = 'SECURITY.md'; type = 'blob' }
            )
        }
    }
}

function Save-Fixture([object]$Value) {
    $Value | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $fixturePath -Encoding utf8NoBOM
}
function Test-Rejected([string]$Name, [scriptblock]$Mutation) {
    $candidate = $fixture | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30
    & $Mutation $candidate
    Save-Fixture $candidate
    $rejected = $false
    try { & $guard -FixturePath $fixturePath } catch { $rejected = $true }
    if (-not $rejected) { throw "Expected production configuration to reject '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

Save-Fixture $fixture
& $guard -FixturePath $fixturePath
Write-Output 'ACCEPTED coordinator controls, strict required CI, two independent reviewers and separate minimal public buyer feed.'

Test-Rejected 'coordinator repository is private' { param($x) $x.repository.private = $true }
Test-Rejected 'coordinator default branch changed' { param($x) $x.repository.default_branch = 'release' }
Test-Rejected 'main ruleset inactive' { param($x) $x.rulesets[0].enforcement = 'disabled' }
Test-Rejected 'main ruleset missing deletion protection' { param($x) $x.rulesets[0].rules = @($x.rulesets[0].rules | Where-Object type -ne 'deletion') }
Test-Rejected 'main ruleset missing required review' { param($x) $x.rulesets[0].rules[2].parameters.required_approving_review_count = 0 }
Test-Rejected 'main ruleset retains stale review approvals' { param($x) $x.rulesets[0].rules[2].parameters.dismiss_stale_reviews_on_push = $false }
Test-Rejected 'main ruleset has only obsolete stale-review field' {
    param($x)
    $parameters = $x.rulesets[0].rules[2].parameters
    $parameters.PSObject.Properties.Remove('dismiss_stale_reviews_on_push')
    $parameters | Add-Member -NotePropertyName dismiss_stale_reviews -NotePropertyValue $true
}
Test-Rejected 'main ruleset missing required coordinator CI' { param($x) $x.rulesets[0].rules = @($x.rulesets[0].rules | Where-Object type -ne 'required_status_checks') }
Test-Rejected 'main ruleset has wrong required coordinator CI' { param($x) $x.rulesets[0].rules[3].parameters.required_status_checks[0].context = 'Other workflow' }
Test-Rejected 'main ruleset accepts matching CI name from another integration' { param($x) $x.rulesets[0].rules[3].parameters.required_status_checks[0].integration_id = 807020 }
Test-Rejected 'main ruleset allows any source for the required CI' { param($x) $x.rulesets[0].rules[3].parameters.required_status_checks[0].integration_id = -1 }
Test-Rejected 'main ruleset omits the required CI integration' { param($x) $x.rulesets[0].rules[3].parameters.required_status_checks[0].PSObject.Properties.Remove('integration_id') }
Test-Rejected 'main ruleset allows stale required CI' { param($x) $x.rulesets[0].rules[3].parameters.strict_required_status_checks_policy = $false }
Test-Rejected 'product tag ruleset inactive' { param($x) $x.rulesets[1].enforcement = 'disabled' }
Test-Rejected 'product tag ruleset missing deletion protection' { param($x) $x.rulesets[1].rules = @($x.rulesets[1].rules | Where-Object type -ne 'deletion') }
Test-Rejected 'product tag ruleset missing update protection' { param($x) $x.rulesets[1].rules = @($x.rulesets[1].rules | Where-Object type -ne 'update') }
Test-Rejected 'production-sign has only one eligible reviewer' { param($x) $x.environments.'production-sign'.protection_rules[0].reviewers = @($reviewers[0]) }
Test-Rejected 'production-publish has only one eligible reviewer' { param($x) $x.environments.'production-publish'.protection_rules[0].reviewers = @($reviewers[0]) }
Test-Rejected 'duplicate nested reviewer identities' {
    param($x)
    $entries = $x.environments.'production-sign'.protection_rules[0].reviewers
    $entries[1].reviewer.id = $entries[0].reviewer.id
}
Test-Rejected 'reviewer IDs supplied only at obsolete top level' {
    param($x)
    $x.environments.'production-sign'.protection_rules[0].reviewers = @(
        [pscustomobject]@{ type = 'User'; id = 1001 },
        [pscustomobject]@{ type = 'Team'; id = 1002 }
    )
}
Test-Rejected 'reviewer has invalid nested identity' {
    param($x)
    $x.environments.'production-publish'.protection_rules[0].reviewers[1].reviewer.id = 0
}
Test-Rejected 'self-review is allowed' { param($x) $x.environments.'production-sign'.protection_rules[0].prevent_self_review = $false }
Test-Rejected 'administrator bypass is enabled' { param($x) $x.environments.'production-publish'.can_admins_bypass = $true }
Test-Rejected 'production-sign branch policy is unrestricted' { param($x) $x.environments.'production-sign'.deployment_branch_policy.custom_branch_policies = $false }
Test-Rejected 'production-publish allows a non-main branch' { param($x) $x.environment_branch_policies.'production-publish'[0].name = 'release' }
Test-Rejected 'source-read allows administrator bypass' { param($x) $x.environments.'source-read'.can_admins_bypass = $true }
Test-Rejected 'source-read administrator bypass configuration missing' { param($x) $x.environments.'source-read'.PSObject.Properties.Remove('can_admins_bypass') }
Test-Rejected 'source-read allows a non-main branch' { param($x) $x.environment_branch_policies.'source-read'[0].name = 'develop' }
Test-Rejected 'buyer feed is not configured' { param($x) $x.buyer_feed = $null }
Test-Rejected 'buyer feed is the coordinator' {
    param($x)
    $x.buyer_feed.repository_name = 'releases'
    $x.buyer_feed.repository.full_name = 'Snidget-lab/releases'
    $x.buyer_feed.url = 'https://github.com/Snidget-lab/releases/releases/'
}
Test-Rejected 'buyer feed is private' { param($x) $x.buyer_feed.repository.private = $true }
Test-Rejected 'buyer feed default branch is not main' { param($x) $x.buyer_feed.repository.default_branch = 'release' }
Test-Rejected 'buyer feed has an extra branch' { param($x) $x.buyer_feed.branches = @($x.buyer_feed.branches[0], [pscustomobject]@{name='dev'}) }
Test-Rejected 'buyer feed contains coordinator tooling' {
    param($x)
    $x.buyer_feed.tree.tree += [pscustomobject]@{ path = '.github/workflows/release.yml'; type = 'blob' }
}
Test-Rejected 'buyer feed URL does not match repository' { param($x) $x.buyer_feed.url = 'https://github.com/Snidget-lab/other/releases/' }
Test-Rejected 'buyer feed tree is truncated' { param($x) $x.buyer_feed.tree.truncated = $true }

Remove-Item -LiteralPath $temp -Recurse -Force
Write-Output 'Production environment fixture tests: PASS (1 eligible, 36 fail-closed cases).'
