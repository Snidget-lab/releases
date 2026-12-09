$ErrorActionPreference = 'Stop'

$workflowPath = Join-Path $PSScriptRoot '../../.github/workflows/heat3-production-sign.yml'
$workflow = [regex]::Replace((Get-Content -LiteralPath $workflowPath -Raw), "`r`n", "`n")
$preflightWorkflow = [regex]::Replace((Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../.github/workflows/heat3-release-preflight.yml') -Raw), "`r`n", "`n")
$postApproval = [regex]::Match($workflow, '(?ms)^  post-approval-revalidation:\r?\n(?<body>.*?)(?=^\s{2}[A-Za-z0-9_-]+:\r?\n|\z)')
if (-not $postApproval.Success) { throw 'The protected post-approval production job is missing.' }
$job = $postApproval.Groups['body'].Value

$orderedSteps = @(
    'Recheck that the exact source run and artifact remain eligible',
    'Download the same private source artifact and enforce its GitHub digest',
    'Revalidate candidate inventory against preflight outputs',
    'Build coordinator-owned signing tools',
    'Compose signed and product-isolated buyer/seller packages',
    'Prepare the unpublished private archive bundles',
    'Sign the exact private archive index',
    'Validate the private archive locally before creating a write token',
    'Create a private-archive-only App write token',
    'Upload and verify the unpublished private archive',
    'Always clean signer temporary files'
)
$lastIndex = -1
foreach ($stepName in $orderedSteps) {
    $index = $job.IndexOf("- name: $stepName", [StringComparison]::Ordinal)
    if ($index -lt 0 -or $index -le $lastIndex) {
        throw "The production workflow is missing or misorders '$stepName'."
    }
    $lastIndex = $index
}

if ($workflow -notmatch '(?m)^  actions: read\r?\n  contents: read\r?$' -or
    $workflow -match '(?m)^\s+contents: write\s*$' -or
    $workflow -match 'actions/upload-artifact|softprops/action-gh-release|gh release create|create-release') {
    throw 'The production signing workflow must keep the coordinator token read-only and avoid public artifact/release publication.'
}
if ($workflow -notmatch '(?m)^    runs-on: blacksmith-2vcpu-windows-2025\s*$' -or
    $workflow -notmatch '(?m)^    environment: production-sign\s*$' -or
    $workflow -notmatch '(?m)^  cancel-in-progress: false\s*$' -or
    $workflow -notmatch 'digest-mismatch: error' -or
    $workflow -notmatch 'ArchiveDate = \$env:EXPECTED_ARCHIVE_DATE') {
    throw 'Production signing must remain on the protected Windows route and preserve the exact source/artifact handoff.'
}
if ($preflightWorkflow -notmatch '(?ms)^  workflow_call:.*?^      archive_date:\r?\n        description:[^\r\n]*\r?\n        value: \$\{\{ jobs\.read-only-preflight\.outputs\.archive_date \}\}' -or
    $preflightWorkflow -notmatch '(?m)^      archive_date: \$\{\{ steps\.source\.outputs\.archive_date \}\}\r?$' -or
    $preflightWorkflow -notmatch 'archive_date=\$\(\$eligible\.ArchiveDate\)' -or
    $workflow -notmatch 'ARCHIVE_DATE: \$\{\{ steps\.source\.outputs\.archive_date \}\}' -or
    $workflow -notmatch '-ArchiveDate \$env:ARCHIVE_DATE') {
    throw 'The UTC archive date must flow from exact source-run metadata through preflight and revalidation into package composition.'
}

$composer = [regex]::Match($job, '(?ms)^      - name: Compose signed and product-isolated buyer/seller packages\r?\n(?<body>.*?)(?=^      - name:|\z)')
if (-not $composer.Success) { throw 'The coordinator composer step is missing.' }
$composeBody = $composer.Groups['body'].Value
if ($composeBody -match '(?i)fixtureonly|allowfixtureonly') {
    throw 'The protected production composer must never enable fixture-only candidates or outputs.'
}
$signingSecrets = @(
    'HEAT3_ARTIFACT_SIGNING_SEED',
    'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED',
    'HEAT3_UPDATE_SIGNING_SEED',
    'HEAT3_CODESIGN_CERT_BASE64',
    'HEAT3_CODESIGN_CERT_PASSWORD',
    'HEAT_LICENSE_MANAGER_CODESIGN_CERT_BASE64',
    'HEAT_LICENSE_MANAGER_CODESIGN_CERT_PASSWORD'
)
foreach ($name in $signingSecrets) {
    $expectedReferences = if ($name -ceq 'HEAT3_UPDATE_SIGNING_SEED') { 2 } else { 1 }
    if ($composeBody -notmatch "secrets\.$name\b" -or
        [regex]::Matches($workflow, "secrets\.$name\b").Count -ne $expectedReferences) {
        throw "Signing secret '$name' must be injected only into its expected protected signing step(s)."
    }
}
$indexSigner = [regex]::Match($job, '(?ms)^      - name: Sign the exact private archive index\r?\n(?<body>.*?)(?=^      - name:|\z)')
if (-not $indexSigner.Success -or
    $indexSigner.Groups['body'].Value -notmatch 'sign-archive-index' -or
    $indexSigner.Groups['body'].Value -notmatch 'verify-archive-index' -or
    [regex]::Matches($indexSigner.Groups['body'].Value, '--repository \\$buyerRepository').Count -ne 2 -or
    $indexSigner.Groups['body'].Value -notmatch 'UPDATE_SIGNING_SEED: \$\{\{ secrets\.HEAT3_UPDATE_SIGNING_SEED \}\}') {
    throw 'The exact private archive index must receive a purpose-specific signature before any archive write credential is created.'
}

$archiveToken = [regex]::Match($job, '(?ms)^      - name: Create a private-archive-only App write token\r?\n(?<body>.*?)(?=^      - name:|\z)')
if (-not $archiveToken.Success -or
    $archiveToken.Groups['body'].Value -notmatch 'repositories: private-releases' -or
    $archiveToken.Groups['body'].Value -notmatch 'permission-contents: write' -or
    $archiveToken.Groups['body'].Value -match 'permission-actions:') {
    throw 'The private archive token must be repository-scoped and limited to contents:write.'
}
if ([regex]::Matches($workflow, 'secrets\.HEAT3_PRIVATE_ARCHIVE_APP_PRIVATE_KEY\b').Count -ne 1 -or
    [regex]::Matches($workflow, 'HEAT3_PRIVATE_ARCHIVE_TOKEN:').Count -ne 1) {
    throw 'Private archive credentials must be created after local validation and passed only to the uploader step.'
}
if ($job.IndexOf('-LocalValidationOnly', [StringComparison]::Ordinal) -gt
    $job.IndexOf('Create a private-archive-only App write token', [StringComparison]::Ordinal)) {
    throw 'The private archive must validate locally before a write token is minted.'
}

$cleanup = Join-Path $PSScriptRoot 'cleanup-production-sign-temp.ps1'
$tempRoot = Join-Path $env:TEMP ('heat3-production-sign-cleanup-test-' + [guid]::NewGuid().ToString('N'))
$runnerTemp = Join-Path $tempRoot '_temp'
New-Item -ItemType Directory -Path $runnerTemp -Force | Out-Null
$outside = Join-Path $tempRoot 'preserve.txt'
[IO.File]::WriteAllText($outside, 'preserve')
try {
    foreach ($name in @('heat3-source-candidate', 'heat3-release-staging', 'heat3-private-archive', 'heat3-buyer-publish', 'heat3-coordinator-cargo-target',
        ('heat3-private-composer-build-' + [guid]::NewGuid().ToString('N')))) {
        $directory = Join-Path $runnerTemp $name
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $directory 'temporary.bin'), 'fixture')
    }
    & $cleanup -RunnerTemp $runnerTemp | Out-Null
    if (@(Get-ChildItem -LiteralPath $runnerTemp -Force).Count -ne 0 -or
        -not (Test-Path -LiteralPath $outside)) {
        throw 'Run-scoped cleanup removed an unrelated file or left a registered temporary directory.'
    }
    $unsafeRootRejected = $false
    try { & $cleanup -RunnerTemp $tempRoot | Out-Null } catch { $unsafeRootRejected = $true }
    if (-not $unsafeRootRejected) { throw 'Cleanup accepted a parent outside the runner _temp directory.' }
} finally {
    $tempRootFull = [IO.Path]::GetFullPath($tempRoot).TrimEnd('\', '/')
    $tempBase = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\', '/')
    if ($tempRootFull.StartsWith($tempBase + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -and
        (Test-Path -LiteralPath $tempRootFull)) {
        Remove-Item -LiteralPath $tempRootFull -Recurse -Force
    }
}

if ($workflow -match 'https://github.com/Snidget-lab/releases/releases/' -or
    $workflow -notmatch 'HEAT3_BUYER_FEED_REPOSITORY' -or
    $workflow -notmatch 'HEAT3_BUYER_FEED_URL' -or
    $workflow -notmatch 'permission-pull-requests: read' -or
    $workflow -notmatch '-BuyerRepository "Snidget-lab/\$env:HEAT3_BUYER_FEED_REPOSITORY"' -or
    $workflow -notmatch '-BuyerReleaseUrl \$env:HEAT3_BUYER_FEED_URL' -or
    $workflow -notmatch '\$allowedUrlRules = "github.com\|/\$buyerRepository/releases/"' -or
    $preflightWorkflow -notmatch 'permission-pull-requests: read' -or
    $preflightWorkflow -notmatch 'HEAT3_BUYER_FEED_REPOSITORY' -or
    $preflightWorkflow -notmatch 'HEAT3_BUYER_FEED_URL') {
    throw 'Source admission and signed archive composition must bind a separate buyer feed and read fresh PR review evidence.'
}

Write-Output 'Production signing workflow contract tests: PASS (approval order, source binding, buyer-feed binding, credential scope, private archive write, and temp cleanup).'
