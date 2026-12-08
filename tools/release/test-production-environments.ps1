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
        },
        [pscustomobject]@{
            name = 'source-read'; can_admins_bypass = $false
            protection_rules = @([pscustomobject]@{ type = 'branch_policy' })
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
Test-Rejected 'source-read environment is missing' { param($x) $x.environments = @($x.environments | Where-Object name -cne 'source-read') }
Test-Rejected 'source-read branch policy is not main' { param($x) $x.environments[2].branch_policies[0].name = 'release/*' }
Test-Rejected 'source-read waits for a reviewer' { param($x) $x.environments[2].protection_rules += [pscustomobject]@{ type = 'required_reviewers' } }

$preflightWorkflow = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../.github/workflows/heat3-release-preflight.yml') -Raw
$preflightCall = [regex]::Match($preflightWorkflow, '(?ms)^  workflow_call:\r?\n(?<body>.*?)(?=^permissions:)')
if (-not $preflightCall.Success -or $preflightCall.Groups['body'].Value -match 'HEAT3_SOURCE_READ_APP_PRIVATE_KEY') {
    throw 'The reusable preflight must not accept the source App private key from its caller.'
}
if ($preflightWorkflow -notmatch '(?m)^  read-only-preflight:\r?\n\s+runs-on: [^\r\n]+\r?\n\s+environment: source-read\r?$') {
    throw 'The source preflight job must obtain its App key only through the main-only source-read environment.'
}
$signWorkflow = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../.github/workflows/heat3-production-sign.yml') -Raw
$callerJob = [regex]::Match($signWorkflow, '(?ms)^  preflight:\r?\n(?<body>.*?)(?=^  post-approval-revalidation:)')
if (-not $callerJob.Success -or $callerJob.Groups['body'].Value -match '(?m)^\s+secrets:') {
    throw 'The production workflow must not pass a repository secret into the reusable preflight.'
}
$signJob = [regex]::Match($signWorkflow, '(?ms)^  post-approval-revalidation:\r?\n(?<body>.*?)(?=^  [A-Za-z0-9_-]+:\r?\n|\z)')
if (-not $signJob.Success -or $signJob.Groups['body'].Value -notmatch '(?m)^\s+environment: production-sign\s*$' -or
    $signJob.Groups['body'].Value -notmatch 'secrets\.HEAT3_SOURCE_READ_APP_PRIVATE_KEY') {
    throw 'Post-approval source revalidation must use the protected production-sign environment for its App key.'
}
Write-Output 'Production environment preflight fixture tests: PASS (1 valid, 13 fail-closed cases); workflow secret scoping: PASS.'
