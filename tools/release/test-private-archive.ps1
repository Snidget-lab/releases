$ErrorActionPreference = 'Stop'
$prepare = Join-Path $PSScriptRoot 'prepare-private-archive.ps1'
$publish = Join-Path $PSScriptRoot 'publish-private-archive.ps1'
$testRoot = Join-Path $env:TEMP ('heat3-private-archive-tests-' + [guid]::NewGuid().ToString('N'))
$sourceSha = '0123456789abcdef0123456789abcdef01234567'
$wrongSha = '1123456789abcdef0123456789abcdef01234567'
$productId = '1234567890abcdef1234567890abcdef'
$otherProductId = '2234567890abcdef1234567890abcdef'
$packageVersion = '2.0.0'
$sellerPackageVersion = '0.1.0'
$runId = '987654321'
$stamp = '20261208'
$licenseKeyringFingerprint = 'sha256:' + ('a' * 64)
$buyerArtifactKeyFingerprint = 'b' * 64
$sellerArtifactKeyFingerprint = 'c' * 64
$updateKeyringFingerprint = 'd' * 64
$updateManifestKeyId = 'heat3-update-1'

function Get-Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Add-Checksums([string]$Directory) {
    $files = @(Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name)
    $lines = @($files | ForEach-Object { "$(Get-Hash $_.FullName) *$($_.Name)" })
    [IO.File]::WriteAllText((Join-Path $Directory 'SHA256SUMS'), ($lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
}

function New-Fixture([string]$Root) {
    $buyer = Join-Path $Root 'buyer'
    $seller = Join-Path $Root 'seller'
    New-Item -ItemType Directory -Path $buyer,$seller -Force | Out-Null
    $buyerNames = @("heat3_povorotnik-$packageVersion.msi", "heat3_povorotnik-$packageVersion-$stamp.zip", 'update-manifest-v1.json')
    $sellerNames = @("heat-license-manager-$sellerPackageVersion.msi", "heat-license-manager-$sellerPackageVersion-$stamp.zip")
    foreach ($name in $buyerNames) { [IO.File]::WriteAllText((Join-Path $buyer $name), "buyer fixture $name") }
    foreach ($name in $sellerNames) { [IO.File]::WriteAllText((Join-Path $seller $name), "seller fixture $name") }
    foreach ($side in @(
        [pscustomobject]@{ Directory = $buyer; App = 'buyer'; Names = $buyerNames },
        [pscustomobject]@{ Directory = $seller; App = 'seller'; Names = $sellerNames }
    )) {
        $records = foreach ($name in $side.Names) {
            $path = Join-Path $side.Directory $name
            [pscustomobject]@{
                name = $name
                sha256 = Get-Hash $path
                size_bytes = (Get-Item -LiteralPath $path).Length
                authenticode = if ($name.EndsWith('.msi') -and $side.App -ceq 'buyer') { 'Valid' }
                    elseif ($name.EndsWith('.msi')) { 'PinnedSelfSigned' }
                    elseif ($name.EndsWith('.zip')) { 'ContainedSignedExecutable' }
                    else { 'Ed25519SignedUpdateManifest' }
            }
        }
        $isBuyer = $side.App -ceq 'buyer'
        $provenance = [ordered]@{
            schema_version = 6
            source_commit = $sourceSha
            source_ref = 'refs/heads/main'
            source_tree_dirty = $false
            fixture_only = $false
            source_commit_kind = 'clean_checkout'
            package_version = if ($side.App -ceq 'buyer') { $packageVersion } else { $sellerPackageVersion }
            application = $side.App
            product_profile = $side.App
            product_id = if ($isBuyer) { $productId } else { $null }
            target = 'x86_64-pc-windows-msvc'
            offline_public_keyring_fingerprint = if ($isBuyer) { $licenseKeyringFingerprint } else { $null }
            artifact_public_keys_fingerprint = if ($isBuyer) { $buyerArtifactKeyFingerprint } else { $sellerArtifactKeyFingerprint }
            update_manifest = if ($isBuyer) { 'update-manifest-v1.json' } else { $null }
            update_manifest_key_id = if ($isBuyer) { $updateManifestKeyId } else { $null }
            update_manifest_keyring_fingerprint = if ($isBuyer) { $updateKeyringFingerprint } else { $null }
            artifacts = @($records)
        }
        [IO.File]::WriteAllText((Join-Path $side.Directory 'release-provenance.json'),
            ($provenance | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    }
    return [pscustomobject]@{ Buyer = $buyer; Seller = $seller }
}

function Invoke-Prepare([object]$Fixture, [string]$Output, [string]$Sha = $sourceSha,
    [string]$Product = $productId, [string]$RequestedVersion = $packageVersion,
    [string]$RequestedSellerVersion = $sellerPackageVersion, [string]$Ref = 'refs/heads/main') {
    & $prepare -BuyerDirectory $Fixture.Buyer -SellerDirectory $Fixture.Seller `
        -OutputDirectory $Output -SourceSha $Sha -ProductId $Product -Version $RequestedVersion `
        -SellerVersion $RequestedSellerVersion -RunId $runId `
        -LicenseKeyringFingerprint $licenseKeyringFingerprint -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint `
        -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint -UpdateKeyringFingerprint $updateKeyringFingerprint `
        -UpdateManifestKeyId $updateManifestKeyId -SourceRef $Ref
}

function Copy-PristineFixture([string]$Name) {
    $root = Join-Path $testRoot $Name
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $paths = New-Fixture $root
    return [pscustomobject]@{ Root = $root; Buyer = $paths.Buyer; Seller = $paths.Seller }
}

function Test-Rejected([string]$Name, [scriptblock]$Mutation, [string]$Sha = $sourceSha,
    [string]$Product = $productId, [string]$RequestedVersion = $packageVersion, [string]$Ref = 'refs/heads/main') {
    $fixture = Copy-PristineFixture ('reject-' + [guid]::NewGuid().ToString('N'))
    & $Mutation $fixture
    $rejected = $false
    try {
        Invoke-Prepare -Fixture $fixture -Output (Join-Path $fixture.Root 'out') -Sha $Sha -Product $Product -RequestedVersion $RequestedVersion -Ref $Ref | Out-Null
    } catch { $rejected = $true }
    if (-not $rejected) { throw "Expected private archive preparation to reject '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

try {
    $valid = Copy-PristineFixture 'valid'
    Add-Checksums $valid.Buyer
    Add-Checksums $valid.Seller
    Invoke-Prepare -Fixture $valid -Output (Join-Path $valid.Root 'out') | Out-Null
    $output = Join-Path $valid.Root 'out'
    $index = Get-Content -LiteralPath (Join-Path $output 'archive-index.json') -Raw | ConvertFrom-Json
    if ($index.schema_version -ne 1 -or $index.source_commit -cne $sourceSha -or
        $index.source_ref -cne 'refs/heads/main' -or $index.product_id -cne $productId -or
        $index.version -cne $packageVersion -or $index.seller_version -cne $sellerPackageVersion -or
        $index.run_id -cne $runId -or $index.bundles.Count -ne 2 -or
        $index.license_keyring_fingerprint -cne $licenseKeyringFingerprint -or
        $index.buyer_artifact_key_fingerprint -cne $buyerArtifactKeyFingerprint -or
        $index.seller_artifact_key_fingerprint -cne $sellerArtifactKeyFingerprint -or
        $index.update_keyring_fingerprint -cne $updateKeyringFingerprint -or
        $index.update_manifest_key_id -cne $updateManifestKeyId) {
        throw 'The archive index does not bind the exact source, product, version, run, and two profiles.'
    }
    foreach ($bundle in @($index.bundles)) {
        $path = Join-Path $output $bundle.name
        if ((Get-Hash $path) -cne $bundle.sha256 -or (Get-Item -LiteralPath $path).Length -ne [long]$bundle.size_bytes) {
            throw "The archive index digest does not match '$($bundle.name)'."
        }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $buyerBundle = [IO.Compression.ZipFile]::OpenRead((Join-Path $output $index.bundles[0].name))
    try {
        if (@($buyerBundle.Entries | Where-Object { $_.FullName -match '(?i)seller|license.manager' }).Count -gt 0) {
            throw 'The buyer archive bundle contains seller files.'
        }
    } finally { $buyerBundle.Dispose() }
    $sellerBundle = [IO.Compression.ZipFile]::OpenRead((Join-Path $output $index.bundles[1].name))
    try {
        if (@($sellerBundle.Entries | Where-Object { $_.FullName -ceq 'update-manifest-v1.json' }).Count -gt 0) {
            throw 'The seller archive bundle contains the buyer update manifest.'
        }
    } finally { $sellerBundle.Dispose() }
    & $publish -ArchiveDirectory $output -LicenseKeyringFingerprint $licenseKeyringFingerprint `
        -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint `
        -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -LocalValidationOnly | Out-Null
    Write-Output 'ACCEPTED archive upload preflight without network access'

    $tamperedOutput = Join-Path $valid.Root 'tampered-output'
    Copy-Item -LiteralPath $output -Destination $tamperedOutput -Recurse
    $tamperedBuyer = Join-Path $tamperedOutput $index.bundles[0].name
    [IO.File]::AppendAllText($tamperedBuyer, 'modified')
    $tamperedRejected = $false
    try {
        & $publish -ArchiveDirectory $tamperedOutput -LicenseKeyringFingerprint $licenseKeyringFingerprint `
            -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint `
            -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -LocalValidationOnly | Out-Null
    } catch { $tamperedRejected = $true }
    if (-not $tamperedRejected) { throw 'Expected private archive upload preflight to reject modified bundle bytes.' }
    Write-Output 'REJECTED as expected: modified archive bundle bytes'
    Write-Output 'ACCEPTED separate buyer and seller bundles with exact source-bound index'

    Test-Rejected 'wrong source SHA' {} $wrongSha
    Test-Rejected 'wrong Product ID' {} $sourceSha $otherProductId
    Test-Rejected 'wrong package version' {} $sourceSha $productId '2.0.1'
    $wrongSeller = Copy-PristineFixture ('reject-seller-version-' + [guid]::NewGuid().ToString('N'))
    $rejectedSellerVersion = $false
    try { Invoke-Prepare -Fixture $wrongSeller -Output (Join-Path $wrongSeller.Root 'out') -RequestedSellerVersion '0.2.0' | Out-Null }
    catch { $rejectedSellerVersion = $true }
    if (-not $rejectedSellerVersion) { throw 'Expected private archive preparation to reject a mismatched seller package version.' }
    Write-Output 'REJECTED as expected: wrong seller package version'
    Test-Rejected 'source ref is not protected main' {} $sourceSha $productId $packageVersion 'refs/tags/v2.0.0'
    Test-Rejected 'wrong buyer license keyring fingerprint' {
        param($x)
        $p = Join-Path $x.Buyer 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.offline_public_keyring_fingerprint = 'sha256:' + ('e' * 64)
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'wrong buyer artifact signer fingerprint' {
        param($x)
        $p = Join-Path $x.Buyer 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.artifact_public_keys_fingerprint = 'e' * 64
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'wrong update manifest keyring fingerprint' {
        param($x)
        $p = Join-Path $x.Buyer 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.update_manifest_keyring_fingerprint = 'e' * 64
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'wrong seller artifact signer fingerprint' {
        param($x)
        $p = Join-Path $x.Seller 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.artifact_public_keys_fingerprint = 'e' * 64
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'unexpected seller file in buyer staging' { param($x) [IO.File]::WriteAllText((Join-Path $x.Buyer 'heat-license-manager.exe'), 'seller') }
    Test-Rejected 'buyer update manifest in seller staging' { param($x) [IO.File]::WriteAllText((Join-Path $x.Seller 'update-manifest-v1.json'), 'buyer manifest') }
    Test-Rejected 'fixture-only provenance' {
        param($x)
        $p = Join-Path $x.Buyer 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.fixture_only = $true
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'dirty source provenance' {
        param($x)
        $p = Join-Path $x.Seller 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.source_tree_dirty = $true
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'staged asset digest mismatch' { param($x) [IO.File]::AppendAllText((Join-Path $x.Buyer "heat3_povorotnik-$packageVersion.msi"), 'tampered') }
    Test-Rejected 'checksum file mismatch' {
        param($x)
        Add-Checksums $x.Buyer
        [IO.File]::AppendAllText((Join-Path $x.Buyer 'SHA256SUMS'), '0000 *heat3_povorotnik-2.0.0.msi')
    }
    Test-Rejected 'nested unreviewed content' { param($x) New-Item -ItemType Directory -Path (Join-Path $x.Seller 'nested') | Out-Null }
    Test-Rejected 'buyer provenance claims seller profile' {
        param($x)
        $p = Join-Path $x.Buyer 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.product_profile = 'seller'
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'seller product carries buyer identity' {
        param($x)
        $p = Join-Path $x.Seller 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.product_id = $productId
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    $overlap = Copy-PristineFixture ('reject-output-overlap-' + [guid]::NewGuid().ToString('N'))
    $rejectedOverlap = $false
    try { Invoke-Prepare -Fixture $overlap -Output (Join-Path $overlap.Buyer 'archive-output') | Out-Null }
    catch { $rejectedOverlap = $true }
    if (-not $rejectedOverlap) { throw 'Expected private archive preparation to reject output nested in a release input.' }
    Write-Output 'REJECTED as expected: output path overlaps buyer input'
    Write-Output 'Private archive preparation fixtures: PASS (1 valid, 19 fail-closed cases).'
    Write-Output 'Private archive upload preflight fixtures: PASS (1 valid, 1 tamper rejection; no network).'
} finally {
    $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $resolvedTestRoot = [IO.Path]::GetFullPath($testRoot)
    if ($resolvedTestRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and
        $resolvedTestRoot -match 'heat3-private-archive-tests-[0-9a-f]{32}$' -and
        (Test-Path -LiteralPath $resolvedTestRoot)) {
        Remove-Item -LiteralPath $resolvedTestRoot -Recurse -Force
    }
}
