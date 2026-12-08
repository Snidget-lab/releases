$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'assert-production-environments.ps1'

function Copy-State([object]$State) {
    return ($State | ConvertTo-Json -Depth 30 | ConvertFrom-Json)
}

function Test-Rejected([string]$Name, [scriptblock]$Mutation) {
    $candidate = Copy-State $state
    & $Mutation $candidate
    $rejected = $false
    try {
        & $guard -FixtureState $candidate | Out-Null
    } catch {
        $rejected = $true
    }
    if (-not $rejected) { throw "Expected preflight to reject fixture '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

$state = [pscustomobject]@{
    repository = [pscustomobject]@{ full_name = 'Snidget-lab/releases'; private = $false; default_branch = 'main' }
    rulesets = @(
        [pscustomobject]@{
            name = 'Protect shared release repository main'; target = 'branch'; enforcement = 'active'
            conditions = [pscustomobject]@{ ref_name = [pscustomobject]@{ include = @('refs/heads/main'); exclude = @() } }
            bypass_actors = @()
            rules = @([pscustomobject]@{
                type = 'pull_request'
                parameters = [pscustomobject]@{
                    required_approving_review_count = 1
                    dismiss_stale_reviews_on_push = $true
                    require_last_push_approval = $true
                }
            })
        },
        [pscustomobject]@{
            name = 'Protect product version tags'; target = 'tag'; enforcement = 'active'
            conditions = [pscustomobject]@{ ref_name = [pscustomobject]@{ include = @('refs/tags/*-v*'); exclude = @() } }
            bypass_actors = @()
            rules = @([pscustomobject]@{ type = 'deletion' }, [pscustomobject]@{ type = 'update' })
        }
    )
    environments = @(
        [pscustomobject]@{
            name = 'production-sign'; can_admins_bypass = $false
            protection_rules = @([pscustomobject]@{
                type = 'required_reviewers'; prevent_self_review = $true
                reviewers = @(
                    [pscustomobject]@{ id = 26489159; type = 'User' },
                    [pscustomobject]@{ id = 24681012; type = 'User' }
                )
            })
            deployment_branch_policy = [pscustomobject]@{ custom_branch_policies = $true; protected_branches = $false }
            branch_policies = @([pscustomobject]@{ name = 'main'; type = 'branch' })
        },
        [pscustomobject]@{
            name = 'production-publish'; can_admins_bypass = $false
            protection_rules = @([pscustomobject]@{
                type = 'required_reviewers'; prevent_self_review = $true
                reviewers = @(
                    [pscustomobject]@{ id = 26489159; type = 'User' },
                    [pscustomobject]@{ id = 24681012; type = 'User' }
                )
            })
            deployment_branch_policy = [pscustomobject]@{ custom_branch_policies = $true; protected_branches = $false }
            branch_policies = @([pscustomobject]@{ name = 'main'; type = 'branch' })
        }
    )
}

& $guard -FixtureState $state | Out-Null
Write-Output 'ACCEPTED valid protected setup'
Test-Rejected 'private or wrong buyer destination' { param($x) $x.repository.private = $true }
Test-Rejected 'main ruleset bypass actor' { param($x) $x.rulesets[0].bypass_actors = @([pscustomobject]@{ actor_id = 1 }) }
Test-Rejected 'main does not require independent review' { param($x) $x.rulesets[0].rules[0].parameters.required_approving_review_count = 0 }
Test-Rejected 'product tags can be deleted' { param($x) $x.rulesets[1].rules = @([pscustomobject]@{ type = 'update' }) }
Test-Rejected 'environment admin bypass' { param($x) $x.environments[0].can_admins_bypass = $true }
Test-Rejected 'environment permits self-review' { param($x) $x.environments[0].protection_rules[0].prevent_self_review = $false }
Test-Rejected 'environment reviewer missing' { param($x) $x.environments[0].protection_rules[0].reviewers = @() }
Test-Rejected 'environment has only one reviewer' { param($x) $x.environments[0].protection_rules[0].reviewers = @([pscustomobject]@{ id = 26489159; type = 'User' }) }
Test-Rejected 'environment reviewers are duplicated' { param($x) $x.environments[0].protection_rules[0].reviewers = @([pscustomobject]@{ id = 26489159; type = 'User' }, [pscustomobject]@{ id = 26489159; type = 'User' }) }
Test-Rejected 'deployment branch is not main' { param($x) $x.environments[0].branch_policies[0].name = 'release/*' }
Write-Output 'Production environment preflight fixture tests: PASS (1 valid, 10 fail-closed cases).'
