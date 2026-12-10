$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'assert-private-candidate-artifact.ps1'
$sha = '0123456789abcdef0123456789abcdef01234567'
$productId = '1234567890abcdef1234567890abcdef'
$runId = '987654321'
$runAttempt = '1'
$artifactId = '135792468'
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
$testRoot = Join-Path $tempRoot ('heat3-candidate-artifact-test-' + [Guid]::NewGuid().ToString('N'))
$fixtureRoot = Join-Path $testRoot 'fixture'

New-Item -ItemType Directory -Path (Join-Path $fixtureRoot 'buyer'), (Join-Path $fixtureRoot 'seller') -Force | Out-Null

function New-PeFixture([UInt16]$Machine = 0x8664, [UInt16]$OptionalMagic = 0x20b) {
    [byte[]]$bytes = New-Object byte[] 512
    $bytes[0] = 0x4d
    $bytes[1] = 0x5a
    [Array]::Copy([BitConverter]::GetBytes([int]0x40), 0, $bytes, 0x3c, 4)
    $bytes[0x40] = 0x50
    $bytes[0x41] = 0x45
    [Array]::Copy([BitConverter]::GetBytes($Machine), 0, $bytes, 0x44, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]1), 0, $bytes, 0x46, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]0xf0), 0, $bytes, 0x54, 2)
    [Array]::Copy([BitConverter]::GetBytes($OptionalMagic), 0, $bytes, 0x58, 2)
    return ,$bytes
}

function Set-PeFixture([string]$Root, [string]$RelativePath, [UInt16]$Machine, [UInt16]$OptionalMagic) {
    $relative = $RelativePath.Replace('/', [IO.Path]::DirectorySeparatorChar)
    $path = Join-Path $Root $relative
    [IO.File]::WriteAllBytes($path, (New-PeFixture -Machine $Machine -OptionalMagic $OptionalMagic))
}
$fixturePaths = @(
    'buyer/heat3_povorotnik.exe'
    'buyer/heat-update-helper.exe'
    'seller/heat-license-manager.exe'
)
$records = [Collections.Generic.List[object]]::new()
foreach ($relativePath in $fixturePaths) {
    $path = Join-Path $fixtureRoot $relativePath.Replace('/', '\')
    $bytes = New-PeFixture
    [IO.File]::WriteAllBytes($path, $bytes)
    $expectedProfile = if ($relativePath.StartsWith('seller/')) { 'seller' } else { 'buyer' }
    $records.Add([ordered]@{
        profile = $expectedProfile
        path = $relativePath
        sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        size_bytes = $bytes.Length
    })
}
$index = [ordered]@{
    schema_version = 1
    source_repository = 'Snidget-lab/heat-toolkit'
    source_ref = 'refs/heads/main'
    source_commit = $sha
    source_tree_dirty = $false
    fixture_only = $false
    source_run_id = [long]$runId
    source_run_attempt = [int]$runAttempt
    product_id = $productId
    public_build_diversifier = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789'
    buyer_version = '2.0.0'
    seller_version = '0.1.0'
    target = 'x86_64-pc-windows-msvc'
    buyer_features = @('offline-release', 'online-updates')
    seller_features = @('protected-exe')
    files = @($records.ToArray())
}
[IO.File]::WriteAllText((Join-Path $fixtureRoot 'candidate-index.json'), ($index | ConvertTo-Json -Depth 10) + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))

function Copy-Fixture([string]$Name) {
    $destination = Join-Path $testRoot $Name
    Copy-Item -LiteralPath $fixtureRoot -Destination $destination -Recurse
    return $destination
}

function Test-Rejected([string]$Name, [scriptblock]$Mutation) {
    $caseRoot = Copy-Fixture ('case-' + [Guid]::NewGuid().ToString('N'))
    $indexPath = Join-Path $caseRoot 'candidate-index.json'
    $caseIndex = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json -Depth 20
    & $Mutation $caseIndex $caseRoot
    [IO.File]::WriteAllText($indexPath, ($caseIndex | ConvertTo-Json -Depth 10) + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
    $rejected = $false
    try {
        & $guard -CandidateDirectory $caseRoot -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId $artifactId -ExpectedProductId $productId | Out-Null
    } catch {
        $rejected = $true
    }
    if (-not $rejected) { throw "Expected private candidate verifier to reject '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

try {
    $valid = & $guard -CandidateDirectory $fixtureRoot -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId $artifactId -ExpectedProductId $productId
    $expectedIndexSha = (Get-FileHash -LiteralPath (Join-Path $fixtureRoot 'candidate-index.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($valid.ProductId -cne $productId -or $valid.BuyerVersion -cne '2.0.0' -or
        $valid.SellerVersion -cne '0.1.0' -or $valid.CandidateIndexSha256 -cne $expectedIndexSha) {
        throw 'Candidate verifier did not return the exact verified Product ID, versions, and index digest.'
    }
    # Even a correctly indexed synthetic package with fixture_only=false
    # must not admit the reserved ID in production mode. Conversely fixture
    # mode must not be used for a nonreserved ID.
    $reservedRoot = Copy-Fixture 'reserved-id'
    $reservedIndexPath = Join-Path $reservedRoot 'candidate-index.json'
    $reservedIndex = Get-Content -LiteralPath $reservedIndexPath -Raw | ConvertFrom-Json
    $reservedIndex.product_id = '00000000000000000000000000000001'
    [IO.File]::WriteAllText($reservedIndexPath, ($reservedIndex | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    foreach ($case in @(
        @{ Root = $reservedRoot; Id = $reservedIndex.product_id; Fixture = $false },
        @{ Root = $fixtureRoot; Id = $productId; Fixture = $true }
    )) {
        $rejected = $false
        try {
            & $guard -CandidateDirectory $case.Root -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId $artifactId -ExpectedProductId $case.Id -AllowFixtureOnly:$case.Fixture | Out-Null
        } catch {
            if ($_.Exception.Message -cne 'Reserved fixture Product ID requires fixture-only mode, and vice versa.') { throw }
            $rejected = $true
        }
        if (-not $rejected) { throw 'Candidate validator accepted an invalid fixture identity.' }
    }
    $reservedIndex.fixture_only = $true
    [IO.File]::WriteAllText($reservedIndexPath, ($reservedIndex | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    & $guard -CandidateDirectory $reservedRoot -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId $artifactId -ExpectedProductId $reservedIndex.product_id -AllowFixtureOnly | Out-Null
    Write-Output 'ACCEPTED exact source-bound candidate and reserved fixture only in its matching mode.'
    Test-Rejected 'wrong source SHA' { param($x) $x.source_commit = ('f' * 40) }
    Test-Rejected 'wrong source repository' { param($x) $x.source_repository = 'other/repository' }
    Test-Rejected 'wrong source ref' { param($x) $x.source_ref = 'refs/heads/feature' }
    Test-Rejected 'dirty source tree' { param($x) $x.source_tree_dirty = $true }
    Test-Rejected 'fixture-only build' { param($x) $x.fixture_only = $true }
    Test-Rejected 'wrong source run ID' { param($x) $x.source_run_id = 987654322 }
    Test-Rejected 'wrong source run attempt' { param($x) $x.source_run_attempt = 2 }
    Test-Rejected 'wrong Product ID' { param($x) $x.product_id = ('f' * 32) }
    Test-Rejected 'non-production target' { param($x) $x.target = 'x86_64-pc-windows-gnu' }
    Test-Rejected 'license-disabled buyer features' { param($x) $x.buyer_features = @('online-updates') }
    Test-Rejected 'unexpected seller features' { param($x) $x.seller_features = @('protected-exe', 'fixture') }
    Test-Rejected 'wrong buyer version format' { param($x) $x.buyer_version = 'v2.0.0' }
    Test-Rejected 'unexpected index property' { param($x) $x | Add-Member -NotePropertyName extra -NotePropertyValue 'not allowed' }
    Test-Rejected 'duplicate binary inventory entry' { param($x) $x.files = @($x.files[0], $x.files[0], $x.files[2]) }
    Test-Rejected 'unexpected file' {
        param($x, $root)
        [IO.File]::WriteAllText((Join-Path $root 'buyer/unreviewed.dll'), 'extra')
    }
    Test-Rejected 'missing executable' { param($x, $root) Remove-Item -LiteralPath (Join-Path $root 'seller/heat-license-manager.exe') }
    Test-Rejected 'tampered executable bytes' { param($x, $root) [IO.File]::WriteAllText((Join-Path $root 'buyer/heat3_povorotnik.exe'), 'tampered') }
    Test-Rejected 'wrong indexed file size' { param($x) $x.files[0].size_bytes = 9999 }
    Test-Rejected 'wrong indexed file digest' { param($x) $x.files[1].sha256 = ('f' * 64) }
    Test-Rejected 'wrong binary profile mapping' { param($x) ($x.files | Where-Object { $_.path -ceq 'seller/heat-license-manager.exe' }).profile = 'buyer' }
    Test-Rejected 'candidate index exceeds 1 MiB' { param($x) $x | Add-Member -NotePropertyName padding -NotePropertyValue ('x' * 1048577) }
    Test-Rejected 'x86 PE architecture' {
        param($x, $root)
        Set-PeFixture -Root $root -RelativePath 'buyer/heat3_povorotnik.exe' -Machine 0x14c -OptionalMagic 0x10b
        $record = @($x.files | Where-Object { $_.path -ceq 'buyer/heat3_povorotnik.exe' })[0]
        $path = Join-Path $root 'buyer/heat3_povorotnik.exe'
        $record.size_bytes = (Get-Item -LiteralPath $path).Length
        $record.sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    Test-Rejected 'PE32 optional header' {
        param($x, $root)
        Set-PeFixture -Root $root -RelativePath 'buyer/heat3_povorotnik.exe' -Machine 0x8664 -OptionalMagic 0x10b
        $record = @($x.files | Where-Object { $_.path -ceq 'buyer/heat3_povorotnik.exe' })[0]
        $path = Join-Path $root 'buyer/heat3_povorotnik.exe'
        $record.size_bytes = (Get-Item -LiteralPath $path).Length
        $record.sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $badInputRejected = $false
    try {
        & $guard -CandidateDirectory $fixtureRoot -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId '0' -ExpectedProductId $productId | Out-Null
    } catch { $badInputRejected = $true }
    if (-not $badInputRejected) { throw 'Expected private candidate verifier to reject a noncanonical artifact ID.' }
    Write-Output 'REJECTED as expected: noncanonical artifact ID'
    Write-Output 'Private candidate artifact fixtures: PASS (including early reserved-ID mode checks).'
} finally {
    if ([IO.Path]::GetFullPath($testRoot).StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $testRoot)) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
