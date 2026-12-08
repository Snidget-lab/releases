param(
    [Parameter(Mandatory = $true)][string]$CandidateDirectory,
    [Parameter(Mandatory = $true)][string]$SourceSha,
    [Parameter(Mandatory = $true)][string]$SourceRunId,
    [Parameter(Mandatory = $true)][string]$SourceRunAttempt,
    [Parameter(Mandatory = $true)][string]$ArtifactId,
    [Parameter(Mandatory = $true)][string]$ExpectedProductId
)

$ErrorActionPreference = 'Stop'
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$' -or
    $SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $ArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $ExpectedProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$') {
    throw 'Candidate verification requires canonical source, run, artifact, and Product ID values.'
}

$candidatePath = [IO.Path]::GetFullPath($CandidateDirectory)
if (-not (Test-Path -LiteralPath $candidatePath -PathType Container)) {
    throw 'The downloaded source candidate directory is missing.'
}
$rootItem = Get-Item -LiteralPath $candidatePath -Force
if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The downloaded source candidate root must not be a reparse point.'
}

$expectedDirectories = @('buyer', 'seller')
$expectedFiles = @(
    [pscustomobject]@{ profile = 'buyer'; path = 'buyer/heat3_povorotnik.exe' },
    [pscustomobject]@{ profile = 'buyer'; path = 'buyer/heat-update-helper.exe' },
    [pscustomobject]@{ profile = 'seller'; path = 'seller/heat-license-manager.exe' }
)
$tree = @(Get-ChildItem -LiteralPath $candidatePath -Force -Recurse)
if (@($tree | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
    throw 'The source candidate contains a reparse point.'
}
$actualDirectories = @($tree | Where-Object PSIsContainer | ForEach-Object {
    [IO.Path]::GetRelativePath($candidatePath, $_.FullName).Replace('\', '/')
} | Sort-Object -CaseSensitive)
$actualFiles = @($tree | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
    [IO.Path]::GetRelativePath($candidatePath, $_.FullName).Replace('\', '/')
} | Sort-Object -CaseSensitive)
$expectedFilePaths = @('buyer/heat-update-helper.exe', 'buyer/heat3_povorotnik.exe', 'candidate-index.json', 'seller/heat-license-manager.exe') | Sort-Object -CaseSensitive
if ($actualDirectories.Count -ne $expectedDirectories.Count -or
    @(Compare-Object -ReferenceObject ($expectedDirectories | Sort-Object -CaseSensitive) -DifferenceObject $actualDirectories -CaseSensitive).Count -gt 0 -or
    $actualFiles.Count -ne $expectedFilePaths.Count -or
    @(Compare-Object -ReferenceObject $expectedFilePaths -DifferenceObject $actualFiles -CaseSensitive).Count -gt 0) {
    throw 'The downloaded candidate tree does not match the exact buyer/seller allowlist.'
}

$indexPath = Join-Path $candidatePath 'candidate-index.json'
try {
    $index = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json -Depth 20
} catch {
    throw "The private candidate index is not valid JSON: $($_.Exception.Message)"
}
$expectedIndexProperties = @(
    'schema_version', 'source_repository', 'source_ref', 'source_commit', 'source_tree_dirty',
    'fixture_only', 'source_run_id', 'source_run_attempt', 'product_id', 'public_build_diversifier',
    'buyer_version', 'seller_version', 'target', 'buyer_features', 'seller_features', 'files'
) | Sort-Object -CaseSensitive
$actualIndexProperties = @($index.PSObject.Properties.Name | Sort-Object -CaseSensitive)
if ($actualIndexProperties.Count -ne $expectedIndexProperties.Count -or
    @(Compare-Object -ReferenceObject $expectedIndexProperties -DifferenceObject $actualIndexProperties -CaseSensitive).Count -gt 0) {
    throw 'The private candidate index does not match the supported schema-1 property set.'
}

if ([int]$index.schema_version -ne 1 -or
    [string]$index.source_repository -cne 'Snidget-lab/heat-toolkit' -or
    [string]$index.source_ref -cne 'refs/heads/main' -or
    [string]$index.source_commit -cne $SourceSha -or
    $index.source_tree_dirty -ne $false -or $index.fixture_only -ne $false -or
    [long]$index.source_run_id -ne [long]$SourceRunId -or
    [int]$index.source_run_attempt -ne [int]$SourceRunAttempt -or
    [string]$index.product_id -cne $ExpectedProductId -or
    [string]$index.public_build_diversifier -cnotmatch '^[0-9a-f]{64}$' -or
    [string]$index.buyer_version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
    [string]$index.seller_version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
    [string]$index.target -cne 'x86_64-pc-windows-msvc') {
    throw 'The private candidate index is not bound to this eligible source run, Product ID, and Windows production target.'
}

$buyerFeatures = @($index.buyer_features | Sort-Object -CaseSensitive)
$expectedBuyerFeatures = @('offline-release', 'online-updates') | Sort-Object -CaseSensitive
$sellerFeatures = @($index.seller_features | Sort-Object -CaseSensitive)
$expectedSellerFeatures = @('protected-exe') | Sort-Object -CaseSensitive
if ($buyerFeatures.Count -ne $expectedBuyerFeatures.Count -or
    @(Compare-Object -ReferenceObject $expectedBuyerFeatures -DifferenceObject $buyerFeatures -CaseSensitive).Count -gt 0 -or
    $sellerFeatures.Count -ne $expectedSellerFeatures.Count -or
    @(Compare-Object -ReferenceObject $expectedSellerFeatures -DifferenceObject $sellerFeatures -CaseSensitive).Count -gt 0) {
    throw 'The private candidate feature profiles do not match the production buyer and seller build contract.'
}

$records = @($index.files)
if ($records.Count -ne $expectedFiles.Count) {
    throw 'The private candidate index must contain exactly three executable records.'
}
$recordPaths = @($records | ForEach-Object { [string]$_.path } | Sort-Object -CaseSensitive)
$binaryPaths = @($expectedFiles.path | Sort-Object -CaseSensitive)
if (@(Compare-Object -ReferenceObject $binaryPaths -DifferenceObject $recordPaths -CaseSensitive).Count -gt 0) {
    throw 'The private candidate index does not match the exact binary allowlist.'
}

foreach ($record in $records) {
    $expected = @($expectedFiles | Where-Object { $_.path -ceq [string]$record.path })[0]
    $recordProperties = @($record.PSObject.Properties.Name | Sort-Object -CaseSensitive)
    $expectedRecordProperties = @('profile', 'path', 'sha256', 'size_bytes') | Sort-Object -CaseSensitive
    if ($recordProperties.Count -ne $expectedRecordProperties.Count -or
        @(Compare-Object -ReferenceObject $expectedRecordProperties -DifferenceObject $recordProperties -CaseSensitive).Count -gt 0 -or
        [string]$record.profile -cne [string]$expected.profile -or
        [string]$record.sha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw "The candidate inventory record is invalid: $($record.path)"
    }
    $filePath = Join-Path $candidatePath ([string]$record.path).Replace('/', '\')
    $file = Get-Item -LiteralPath $filePath -Force
    if ($file.PSIsContainer -or $file.Length -le 0 -or
        [long]$file.Length -ne [long]$record.size_bytes -or
        (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$record.sha256) {
        throw "The downloaded candidate file does not match its indexed size and SHA-256: $($record.path)"
    }
}

Write-Output "Private source candidate verified: $SourceSha, run $SourceRunId/$SourceRunAttempt, artifact $ArtifactId, Product ID $ExpectedProductId; files inspected without execution."
