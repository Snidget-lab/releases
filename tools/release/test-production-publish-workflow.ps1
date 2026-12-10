$ErrorActionPreference = 'Stop'

$workflow = [regex]::Replace((Get-Content -LiteralPath (Join-Path $PSScriptRoot './reference-workflows/heat3-production-publish.yml') -Raw), "`r`n", "`n")
$publisher = [regex]::Replace((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'publish-buyer-release.ps1') -Raw), "`r`n", "`n")
$writer = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'publish-public-projection-fixture.ps1') -Raw
$preparer = [regex]::Match($publisher, '(?ms)^function Prepare-PrivateArchive\(.*?(?=^function Open-PinnedBuyerFile\()')
if (-not $preparer.Success) { throw 'Private buyer-only archive preparation function is missing.' }

if ($workflow -notmatch '(?ms)^on:\s*\n\s+workflow_dispatch:\s*\n\s+inputs:\s*\n\s+private_archive_release_id:' -or
    $workflow -match '(?m)^\s+source_sha:' -or
    $workflow -notmatch '(?m)^  actions: read\s*$' -or
    $workflow -notmatch '(?m)^  contents: read\s*$' -or
    $workflow -match '(?m)^\s+contents: write\s*$' -or
    $workflow -notmatch '(?m)^    runs-on: blacksmith-2vcpu-windows-2025\s*$' -or
    $workflow -notmatch '(?m)^    environment: production-publish\s*$' -or
    $workflow -notmatch '(?m)^  cancel-in-progress: false\s*$' -or
    $workflow -match 'actions/upload-artifact|softprops/action-gh-release|gh release create|/releases/latest') {
    throw 'Buyer publisher must be manual, protected, read-only at workflow-token scope, and product-scoped.'
}

$orderedSteps = @(
    'Check out the coordinator without persisted credentials',
    'Check protected production environments and repository rules',
    'Build coordinator buyer verifiers',
    'Create a private-archive-only read token',
    'Download and validate only the signed buyer bundle',
    'Create a fresh source-read-only App token for final admission',
    'Revalidate exact source main, independent PR approval and candidate artifact before publication',
    'Create a public-repository-only write token after validation',
    'Publish only buyer allowlisted assets and read back the release',
    'Always clean buyer publication temporary files'
)
$lastIndex = -1
foreach ($name in $orderedSteps) {
    $index = $workflow.IndexOf("- name: $name", [StringComparison]::Ordinal)
    if ($index -lt 0 -or $index -le $lastIndex) { throw "Buyer publication workflow misorders '$name'." }
    $lastIndex = $index
}

$readToken = [regex]::Match($workflow, '(?ms)^      - name: Create a private-archive-only read token\r?\n(?<body>.*?)(?=^      - name:|\z)')
$writeToken = [regex]::Match($workflow, '(?ms)^      - name: Create a public-repository-only write token after validation\r?\n(?<body>.*?)(?=^      - name:|\z)')
$prepareStep = [regex]::Match($workflow, '(?ms)^      - name: Download and validate only the signed buyer bundle\r?\n(?<body>.*?)(?=^      - name:|\z)')
$publishStep = [regex]::Match($workflow, '(?ms)^      - name: Publish only buyer allowlisted assets and read back the release\r?\n(?<body>.*?)(?=^      - name:|\z)')
$sourceReadToken = [regex]::Match($workflow, '(?ms)^      - name: Create a fresh source-read-only App token for final admission\r?\n(?<body>.*?)(?=^      - name:|\z)')
$sourceRevalidation = [regex]::Match($workflow, '(?ms)^      - name: Revalidate exact source main, independent PR approval and candidate artifact before publication\r?\n(?<body>.*?)(?=^      - name:|\z)')
if (-not $readToken.Success -or $readToken.Groups['body'].Value -notmatch 'repositories: heat-toolkit' -or
    $readToken.Groups['body'].Value -notmatch 'permission-contents: read' -or
    $readToken.Groups['body'].Value -match 'permission-contents: write' -or
    -not $writeToken.Success -or $writeToken.Groups['body'].Value -notmatch 'repositories: \$\{\{ vars\.HEAT3_BUYER_FEED_REPOSITORY \}\}' -or
    $writeToken.Groups['body'].Value -notmatch 'permission-contents: write' -or
    $writeToken.Groups['body'].Value -match 'permission-actions:' -or
    -not $prepareStep.Success -or $prepareStep.Groups['body'].Value -notmatch '-Mode Prepare' -or
    $prepareStep.Groups['body'].Value -notmatch 'HEAT3_PRIVATE_ARCHIVE_READ_TOKEN:' -or
    $prepareStep.Groups['body'].Value -match 'HEAT3_PUBLIC_RELEASE_WRITE_TOKEN:' -or
    -not $publishStep.Success -or $publishStep.Groups['body'].Value -notmatch '-Mode Publish' -or
    $publishStep.Groups['body'].Value -notmatch 'HEAT3_PUBLIC_RELEASE_WRITE_TOKEN:' -or
    $publishStep.Groups['body'].Value -notmatch 'HEAT3_PRIVATE_ARCHIVE_READ_TOKEN:' -or
    $publishStep.Groups['body'].Value -notmatch '-PrivateArchiveReleaseId' -or
    $publishStep.Groups['body'].Value -notmatch '-BuyerRepository' -or
    $publishStep.Groups['body'].Value -notmatch '-BuyerReleaseUrl' -or
    -not $sourceReadToken.Success -or $sourceReadToken.Groups['body'].Value -notmatch 'permission-pull-requests: read' -or
    -not $sourceRevalidation.Success -or $sourceRevalidation.Groups['body'].Value -notmatch 'assert-source-eligibility.ps1' -or
    $sourceRevalidation.Groups['body'].Value -notmatch 'source_artifact_digest') {
    throw 'Private read and public write credentials must be scoped, separate, and created in order.'
}
if ([regex]::Matches($workflow, 'secrets\.HEAT3_PRIVATE_ARCHIVE_APP_PRIVATE_KEY\b').Count -ne 1 -or
    [regex]::Matches($workflow, 'secrets\.HEAT3_PUBLIC_RELEASE_APP_PRIVATE_KEY\b').Count -ne 1 -or
    [regex]::Matches($workflow, 'HEAT3_PRIVATE_ARCHIVE_READ_TOKEN:').Count -ne 2 -or
    [regex]::Matches($workflow, 'HEAT3_PUBLIC_RELEASE_WRITE_TOKEN:').Count -ne 1) {
    throw 'Each app credential must be used only by its designated stage.'
}

$downloadCalls = [regex]::Matches($preparer.Groups[0].Value, 'Download-GitHubAsset')
if ($downloadCalls.Count -ne 3 -or
    $preparer.Groups[0].Value -notmatch "archive-index\.json" -or
    $preparer.Groups[0].Value -notmatch "archive-index\.sig\.json" -or
    $preparer.Groups[0].Value -notmatch '\$buyerAsset\[0\]\.id' -or
    $preparer.Groups[0].Value -match '\$bundles\.Seller|sellerAsset|Seller\.id.*Download-GitHubAsset') {
    throw 'Private archive staging must request only index, signature, and buyer-bundle asset IDs.'
}
if ($publisher -match '/releases/latest' -or $writer -match '/releases/latest' -or
    $writer -match 'api\.github\.com|uploads\.github\.com|Snidget-lab/heat-toolkit' -or
    $publisher -notmatch 'Assert-PrivateArchiveInventory' -or
    $publisher -notmatch 'buyer_repository' -or
    $publisher -notmatch 'buyer_release_url' -or
    [regex]::Matches($publisher, '--repository \$BuyerRepository').Count -lt 2 -or
    $writer -notmatch 'make_latest = ''false''' -or
    $writer -notmatch '\$tag = "\$productId-v\$version"' -or
    $writer -notmatch 'Buyer release version must be newer than the latest published version' -or
    $writer -notmatch 'Assert-PublicAssetsExact \$published') {
    throw 'Buyer publisher must use a monotonic product tag, never generic latest, and verify exact public read-back.'
}

if ($workflow -match 'repositories: releases' -or $workflow -match 'https://github.com/Snidget-lab/releases/releases/') {
    throw 'Buyer publication must not target the coordinator repository.'
}
Write-Output 'Production buyer-publication workflow contract tests: PASS (source revalidation, scoped tokens, separate buyer feed, archive readback, product tag, and cleanup).'
