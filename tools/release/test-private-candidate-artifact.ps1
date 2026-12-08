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
$fixtureContents = @{
    'buyer/heat3_povorotnik.exe' = 'buyer-binary-fixture'
    'buyer/heat-update-helper.exe' = 'update-helper-fixture'
    'seller/heat-license-manager.exe' = 'seller-binary-fixture'
}
$records = [Collections.Generic.List[object]]::new()
foreach ($relativePath in $fixtureContents.Keys) {
    $path = Join-Path $fixtureRoot $relativePath.Replace('/', '\')
    $bytes = [Text.Encoding]::UTF8.GetBytes($fixtureContents[$relativePath])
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
    & $guard -CandidateDirectory $fixtureRoot -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId $artifactId -ExpectedProductId $productId | Out-Null
    Write-Output 'ACCEPTED one exact source-bound buyer/seller candidate without executing binaries'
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
    $badInputRejected = $false
    try {
        & $guard -CandidateDirectory $fixtureRoot -SourceSha $sha -SourceRunId $runId -SourceRunAttempt $runAttempt -ArtifactId '0' -ExpectedProductId $productId | Out-Null
    } catch { $badInputRejected = $true }
    if (-not $badInputRejected) { throw 'Expected private candidate verifier to reject a noncanonical artifact ID.' }
    Write-Output 'REJECTED as expected: noncanonical artifact ID'
    Write-Output 'Private candidate artifact fixtures: PASS (1 valid, 21 fail-closed cases).'
} finally {
    if ([IO.Path]::GetFullPath($testRoot).StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $testRoot)) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
