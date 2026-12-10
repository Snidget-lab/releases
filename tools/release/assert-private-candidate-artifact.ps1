param(
    [Parameter(Mandatory = $true)][string]$CandidateDirectory,
    [Parameter(Mandatory = $true)][string]$SourceSha,
    [Parameter(Mandatory = $true)][string]$SourceRunId,
    [Parameter(Mandatory = $true)][string]$SourceRunAttempt,
    [Parameter(Mandatory = $true)][string]$ArtifactId,
    [Parameter(Mandatory = $true)][string]$ExpectedProductId,
    [switch]$AllowFixtureOnly
)

$ErrorActionPreference = 'Stop'
if ([bool]$AllowFixtureOnly -ne ($ExpectedProductId -ceq '00000000000000000000000000000001')) {
    throw 'Reserved fixture Product ID requires fixture-only mode, and vice versa.'
}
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
$rootItems = @(Get-ChildItem -LiteralPath $candidatePath -Force)
if (@($rootItems | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
    throw 'The source candidate contains a reparse point.'
}
$expectedRootEntries = @('buyer', 'candidate-index.json', 'seller') | Sort-Object -CaseSensitive
$actualRootEntries = @($rootItems | ForEach-Object { $_.Name } | Sort-Object -CaseSensitive)
if ($actualRootEntries.Count -ne $expectedRootEntries.Count -or
    @(Compare-Object -ReferenceObject $expectedRootEntries -DifferenceObject $actualRootEntries -CaseSensitive).Count -gt 0) {
    throw 'The downloaded candidate root does not match the exact allowlist.'
}
$candidateFiles = [Collections.Generic.List[IO.FileInfo]]::new()
foreach ($directoryName in $expectedDirectories) {
    $directoryPath = Join-Path $candidatePath $directoryName
    $directoryItem = Get-Item -LiteralPath $directoryPath -Force
    if (-not $directoryItem.PSIsContainer -or ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Buyer and seller candidate roots must be regular directories.'
    }
    $children = @(Get-ChildItem -LiteralPath $directoryPath -Force)
    if (@($children | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }).Count -gt 0) {
        throw 'Candidate product directories may contain only regular files at one level.'
    }
    foreach ($child in $children) { $candidateFiles.Add($child) }
}
$actualFiles = @($candidateFiles | ForEach-Object {
    [IO.Path]::GetRelativePath($candidatePath, $_.FullName).Replace('\', '/')
} | Sort-Object -CaseSensitive)
$expectedFilePaths = @('buyer/heat-update-helper.exe', 'buyer/heat3_povorotnik.exe', 'candidate-index.json', 'seller/heat-license-manager.exe') | Sort-Object -CaseSensitive
if ($actualFiles.Count -ne ($expectedFilePaths.Count - 1) -or
    @(Compare-Object -ReferenceObject ($expectedFilePaths | Where-Object { $_ -cne 'candidate-index.json' }) -DifferenceObject $actualFiles -CaseSensitive).Count -gt 0 -or
    $candidateFiles.Count -ne ($expectedFilePaths.Count - 1)) {
    throw 'The downloaded candidate tree does not match the exact buyer/seller allowlist.'
}

$indexPath = Join-Path $candidatePath 'candidate-index.json'
$indexFile = Get-Item -LiteralPath $indexPath -Force
if ($indexFile.PSIsContainer -or $indexFile.Length -le 0 -or $indexFile.Length -gt 1048576) {
    throw 'The candidate index must be a regular JSON file no larger than 1 MiB.'
}
$totalCandidateBytes = [long]$indexFile.Length + [long](($candidateFiles | Measure-Object -Property Length -Sum).Sum)
if ($totalCandidateBytes -gt 1073741824) {
    throw 'The uncompressed candidate exceeds the 1 GiB size limit.'
}
$indexStream = [IO.File]::Open($indexPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    if ($indexStream.Length -le 0 -or $indexStream.Length -gt 1048576) {
        throw 'Candidate index exceeds its supported size.'
    }
    $indexBytes = [byte[]]::new([int]$indexStream.Length)
    $indexStream.ReadExactly($indexBytes, 0, $indexBytes.Length)
    $candidateIndexSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($indexBytes)).ToLowerInvariant()
    $index = [Text.UTF8Encoding]::new($false,$true).GetString($indexBytes) | ConvertFrom-Json -Depth 20
} catch { throw 'The private candidate index is not valid bounded UTF-8 JSON.' }
finally { $indexStream.Dispose() }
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
    $index.source_tree_dirty -ne $false -or $index.fixture_only -ne [bool]$AllowFixtureOnly -or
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

function Assert-PeX64Binary([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 128) { throw 'The PE file is too small.' }
        $reader.BaseStream.Position = 0
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(2)) -cne 'MZ') { throw 'The DOS signature is invalid.' }
        $reader.BaseStream.Position = 0x3c
        $peOffset = [long]$reader.ReadUInt32()
        if ($peOffset -lt 64 -or $peOffset -gt 1048576 -or $peOffset + 26 -gt $stream.Length) {
            throw 'The PE header offset is out of range.'
        }
        $reader.BaseStream.Position = $peOffset
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(4)) -cne "PE`0`0") { throw 'The PE signature is invalid.' }
        $machine = $reader.ReadUInt16()
        $sectionCount = $reader.ReadUInt16()
        if ($machine -ne 0x8664 -or $sectionCount -lt 1 -or $sectionCount -gt 96) {
            throw 'The PE machine or section count is invalid.'
        }
        $reader.BaseStream.Position = $peOffset + 20
        $optionalHeaderSize = [long]$reader.ReadUInt16()
        if ($optionalHeaderSize -lt 2 -or $optionalHeaderSize -gt 4096 -or
            $peOffset + 24 + $optionalHeaderSize -gt $stream.Length) {
            throw 'The PE optional header is out of range.'
        }
        $reader.BaseStream.Position = $peOffset + 24
        if ($reader.ReadUInt16() -ne 0x20b) { throw 'The PE optional header is not PE32+.' }
    } catch {
        throw 'A candidate executable is not a valid x86_64 Windows PE32+ file.'
    } finally {
        $reader.Dispose()
        $stream.Dispose()
    }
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
    if ($file.PSIsContainer -or $file.Length -le 0 -or $file.Length -gt 536870912 -or
        [long]$file.Length -ne [long]$record.size_bytes -or
        (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$record.sha256) {
        throw 'A candidate file does not match its indexed size or SHA-256, or exceeds the 512 MiB file limit.'
    }
    Assert-PeX64Binary -Path $filePath
}

# Return the digest of the exact parsed bytes, not a later file read.
Write-Host 'Private source candidate inventory and PE architecture: PASS.'
return [pscustomobject]@{
    CandidateIndexSha256 = $candidateIndexSha256
    ProductId = [string]$index.product_id
    BuyerVersion = [string]$index.buyer_version
    SellerVersion = [string]$index.seller_version
    Files = @(foreach ($record in $records) {
        [pscustomobject]@{ path = [string]$record.path; sha256 = [string]$record.sha256; size_bytes = [long]$record.size_bytes }
    })
}
