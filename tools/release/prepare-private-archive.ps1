param(
    [Parameter(Mandatory = $true)][string]$BuyerDirectory,
    [Parameter(Mandatory = $true)][string]$SellerDirectory,
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [Parameter(Mandatory = $true)][string]$SourceSha,
    [Parameter(Mandatory = $true)][string]$ProductId,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$SellerVersion,
    [Parameter(Mandatory = $true)][string]$SourceRunId,
    [Parameter(Mandatory = $true)][string]$SourceRunAttempt,
    [Parameter(Mandatory = $true)][string]$SourceArtifactId,
    [Parameter(Mandatory = $true)][string]$SourceArtifactDigest,
    [Parameter(Mandatory = $true)][string]$CoordinatorSha,
    [Parameter(Mandatory = $true)][string]$CandidateIndexSha256,
    [Parameter(Mandatory = $true)][string]$LicenseKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$SellerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdateKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdateManifestKeyId,
    [Parameter(Mandatory = $true)][string]$BuyerRepository,
    [Parameter(Mandatory = $true)][string]$BuyerReleaseUrl,
    [ValidateSet('refs/heads/main')][string]$SourceRef = 'refs/heads/main'
)

$ErrorActionPreference = 'Stop'
if ($BuyerRepository -cnotmatch '^Snidget-lab/[A-Za-z0-9._-]{1,100}\z' -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Archive index must bind the separately configured buyer-only repository and canonical release URL.'
}

function Resolve-ReleaseDirectory([string]$Path, [string]$Role) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "$Role staging path must be a real directory, not a file or link."
    }
    return [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path).TrimEnd([char[]]@([char]92, [char]47))
}

function Test-PathContains([string]$Parent, [string]$Child) {
    $parentPath = [IO.Path]::GetFullPath($Parent).TrimEnd([char[]]@([char]92, [char]47))
    $childPath = [IO.Path]::GetFullPath($Child).TrimEnd([char[]]@([char]92, [char]47))
    return $childPath.Equals($parentPath, [StringComparison]::OrdinalIgnoreCase) -or
        $childPath.StartsWith($parentPath + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Provenance([string]$Path, [string]$Application, [string]$Sha, [string]$Ref,
    [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId, [string]$ExpectedLicenseKeyringFingerprint,
    [string]$ExpectedArtifactKeyFingerprint, [string]$ExpectedUpdateKeyringFingerprint,
    [string]$ExpectedUpdateManifestKeyId) {
    try {
        $provenance = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "The $Application release provenance is not valid JSON."
    }
    if ($provenance.schema_version -ne 7 -or
        $provenance.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $provenance.application -cne $Application -or
        $provenance.product_profile -cne $Application -or
        $provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $provenance.package_version -cne $PackageVersion -or
        $provenance.source_commit -cne $Sha -or
        $provenance.source_ref -cne $Ref -or
        $provenance.source_run_id -cne $SourceRunId -or
        $provenance.source_run_attempt -cne $SourceRunAttempt -or
        $provenance.source_artifact_id -cne $SourceArtifactId -or
        $provenance.source_artifact_digest -cne $SourceArtifactDigest -or
        $provenance.coordinator_repository -cne 'Snidget-lab/releases' -or
        $provenance.coordinator_commit -cne $CoordinatorSha -or
        $provenance.candidate_index_sha256 -cne $CandidateIndexSha256 -or
        $provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $provenance.fixture_only -ne $false) {
        throw "The $Application provenance does not match the exact verified source artifact and coordinator build."
    }
    if ($Application -ceq 'buyer') {
        if ($provenance.product_id -cne $ExpectedProductId -or
            $provenance.offline_public_keyring_fingerprint -cne $ExpectedLicenseKeyringFingerprint -or
            $provenance.update_manifest -cne 'update-manifest-v1.json' -or
            $provenance.update_manifest_keyring_fingerprint -cne $ExpectedUpdateKeyringFingerprint -or
            $provenance.update_manifest_key_id -cne $ExpectedUpdateManifestKeyId) {
            throw 'Buyer provenance lacks the expected product, license verifier fingerprint, or signed update manifest.'
        }
    } elseif ($null -ne $provenance.product_id -or $null -ne $provenance.update_manifest -or
        $null -ne $provenance.offline_public_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_key_id) {
        throw 'Seller provenance must not claim buyer licensing identity or update-feed metadata.'
    }
    if ($provenance.artifact_public_keys_fingerprint -cne $ExpectedArtifactKeyFingerprint) {
        throw "$Application provenance does not match the independently approved artifact verifier fingerprint."
    }
    return $provenance
}

function Get-ValidatedReleaseFiles([string]$Directory, [string]$Application, [string]$Sha,
    [string]$Ref, [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId,
    [string]$ExpectedLicenseKeyringFingerprint, [string]$ExpectedArtifactKeyFingerprint,
    [string]$ExpectedUpdateKeyringFingerprint, [string]$ExpectedUpdateManifestKeyId) {
    $entries = @(Get-ChildItem -LiteralPath $Directory -Force)
    if (@($entries | Where-Object { $_.PSIsContainer }).Count -gt 0) {
        throw "$Application staging must be flat; nested directories are not accepted."
    }
    if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
        throw "$Application staging must not contain links or reparse points."
    }
    $files = @($entries | Where-Object { -not $_.PSIsContainer })
    $prefix = if ($Application -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $msiName = "$prefix-$PackageVersion.msi"
    $msi = @($files | Where-Object Name -CEQ $msiName)
    $zip = @($files | Where-Object { $_.Name -cmatch "^$([regex]::Escape($prefix))-$([regex]::Escape($PackageVersion))-[0-9]{8}\.zip$" })
    $provenanceFiles = @($files | Where-Object Name -CEQ 'release-provenance.json')
    $manifestFiles = @($files | Where-Object Name -CEQ 'update-manifest-v1.json')
    $sumFiles = @($files | Where-Object Name -CEQ 'SHA256SUMS')
    if ($msi.Count -ne 1 -or $zip.Count -ne 1 -or $provenanceFiles.Count -ne 1 -or $sumFiles.Count -gt 1) {
        throw "$Application staging requires exactly one versioned MSI, dated ZIP, provenance file, and at most one SHA256SUMS."
    }
    if (($Application -ceq 'buyer' -and $manifestFiles.Count -ne 1) -or
        ($Application -ceq 'seller' -and $manifestFiles.Count -ne 0)) {
        throw 'Buyer staging requires one signed update manifest; seller staging must not contain one.'
    }
    $allowed = @($msiName, $zip[0].Name, 'release-provenance.json', 'SHA256SUMS')
    if ($Application -ceq 'buyer') { $allowed += 'update-manifest-v1.json' }
    $unexpected = @($files | Where-Object { $_.Name -cnotin $allowed })
    if ($unexpected.Count -gt 0) {
        throw "$Application staging contains a file outside its release allowlist: $($unexpected[0].Name)"
    }
    foreach ($file in $files) {
        $sensitiveName = $file.Name -match '(?i)key.vault|keyring|\.pdb$|\.map$|\.log$|\.pfx$|\.p12$|\.sqlite'
        if ($Application -ceq 'buyer' -and $file.Name -match '(?i)seller|license.manager') { $sensitiveName = $true }
        if ($sensitiveName) {
            throw "$Application staging contains a forbidden asset name: $($file.Name)"
        }
    }

    $provenance = Assert-Provenance -Path $provenanceFiles[0].FullName -Application $Application `
        -Sha $Sha -Ref $Ref -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
        -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
        -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
        -PackageVersion $PackageVersion -ExpectedProductId $ExpectedProductId `
        -ExpectedLicenseKeyringFingerprint $ExpectedLicenseKeyringFingerprint `
        -ExpectedArtifactKeyFingerprint $ExpectedArtifactKeyFingerprint `
        -ExpectedUpdateKeyringFingerprint $ExpectedUpdateKeyringFingerprint `
        -ExpectedUpdateManifestKeyId $ExpectedUpdateManifestKeyId
    $records = @{}
    foreach ($record in @($provenance.artifacts)) {
        if ($record.name -isnot [string] -or $record.name -match '[\\/:\x00-\x1f]' -or
            $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$record.size_bytes -le 0 -or
            $record.name -ceq 'release-provenance.json' -or $records.ContainsKey($record.name)) {
            throw "$Application provenance contains an invalid or duplicate asset record."
        }
        $records[$record.name] = $record
    }
    $boundFiles = @($msi[0], $zip[0]) + $manifestFiles
    foreach ($file in $boundFiles) {
        if (-not $records.ContainsKey($file.Name)) {
            throw "$Application provenance does not bind staged file '$($file.Name)'."
        }
        $record = $records[$file.Name]
        if ($file.Length -ne [long]$record.size_bytes -or (Get-FileSha256 $file.FullName) -cne $record.sha256) {
            throw "$Application staged file '$($file.Name)' differs from its provenance digest or size."
        }
        $requiredSignature = if ($file.Extension -ceq '.msi') { @('Valid', 'PinnedSelfSigned') }
            elseif ($file.Extension -ceq '.zip') { @('ContainedSignedExecutable') }
            else { @('Ed25519SignedUpdateManifest') }
        if ($record.authenticode -cnotin $requiredSignature) {
            throw "$Application provenance does not record the expected signature status for '$($file.Name)'."
        }
    }
    if ($sumFiles.Count -eq 1) {
        $sumInputs = @($msi[0], $zip[0]) + @($manifestFiles) + @($provenanceFiles)
        $expectedLines = @($sumInputs | Sort-Object Name | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
        $actualLines = @(Get-Content -LiteralPath $sumFiles[0].FullName)
        if ($actualLines.Count -ne $expectedLines.Count -or ($actualLines -join "`n") -cne ($expectedLines -join "`n")) {
            throw "$Application SHA256SUMS does not match the allowlisted staged files."
        }
    }

    return [pscustomobject]@{
        Directory = $Directory
        Application = $Application
        Files = @($files | Sort-Object Name)
        Provenance = $provenance
        ProvenanceSha256 = Get-FileSha256 $provenanceFiles[0].FullName
    }
}

if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Source SHA must be a full lowercase 40-character commit ID.' }
if ($CoordinatorSha -cnotmatch '^[0-9a-f]{40}$' -or $CandidateIndexSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Coordinator SHA and candidate-index SHA-256 must use canonical lowercase formats.'
}
if ($ProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$') { throw 'Product ID must be a canonical, nonzero lowercase 32-character ID.' }
if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Version must be canonical stable X.Y.Z.' }
if ($SellerVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Seller version must be canonical stable X.Y.Z.' }
if ($SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $SourceArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceArtifactDigest -cnotmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Source run, attempt, artifact ID, and GitHub artifact digest must use canonical formats.'
}
if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
    throw 'Approved public key fingerprints and update key ID must use their canonical formats.'
}

$buyerRoot = Resolve-ReleaseDirectory -Path $BuyerDirectory -Role 'Buyer'
$sellerRoot = Resolve-ReleaseDirectory -Path $SellerDirectory -Role 'Seller'
$outputPath = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd([char[]]@([char]92, [char]47))
if ((Test-PathContains $buyerRoot $sellerRoot) -or (Test-PathContains $sellerRoot $buyerRoot) -or
    (Test-PathContains $buyerRoot $outputPath) -or (Test-PathContains $outputPath $buyerRoot) -or
    (Test-PathContains $sellerRoot $outputPath) -or (Test-PathContains $outputPath $sellerRoot)) {
    throw 'Buyer, seller, and archive output directories must be separate, non-overlapping paths.'
}

$buyer = Get-ValidatedReleaseFiles -Directory $buyerRoot -Application 'buyer' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $Version -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $BuyerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId
$seller = Get-ValidatedReleaseFiles -Directory $sellerRoot -Application 'seller' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $SellerVersion -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $SellerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId

if (Test-Path -LiteralPath $outputPath) {
    $outputItem = Get-Item -LiteralPath $outputPath -Force
    if (-not $outputItem.PSIsContainer -or ($outputItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Archive output path must be a real directory, not a file or link.'
    }
    if (@(Get-ChildItem -LiteralPath $outputPath -Force).Count -ne 0) {
        throw 'Archive output directory must be empty so stale bundles cannot be reused.'
    }
} else {
    New-Item -ItemType Directory -Path $outputPath | Out-Null
}

$tag = "heat3-$ProductId-v$Version-lm-v$SellerVersion-$($SourceSha.Substring(0, 12))-r$SourceRunId"
$bundleSpecs = @(
    [pscustomobject]@{ Release = $buyer; Name = "$tag-buyer.zip" },
    [pscustomobject]@{ Release = $seller; Name = "$tag-seller.zip" }
)
$bundles = foreach ($spec in $bundleSpecs) {
    $destination = Join-Path $outputPath $spec.Name
    $paths = @($spec.Release.Files | ForEach-Object { $_.FullName })
    Compress-Archive -LiteralPath $paths -DestinationPath $destination -CompressionLevel Optimal
    $bundle = Get-Item -LiteralPath $destination
    [pscustomobject]@{
        product_profile = $spec.Release.Application
        name = $bundle.Name
        sha256 = Get-FileSha256 $bundle.FullName
        size_bytes = $bundle.Length
        provenance_sha256 = $spec.Release.ProvenanceSha256
        files = @($spec.Release.Files | ForEach-Object {
            [pscustomobject]@{ name = $_.Name; sha256 = Get-FileSha256 $_.FullName; size_bytes = $_.Length }
        })
    }
}

$index = [ordered]@{
    schema_version = 4
    source_repository = 'Snidget-lab/heat-toolkit'
    source_ref = $SourceRef
    source_commit = $SourceSha
    source_run_id = $SourceRunId
    source_run_attempt = $SourceRunAttempt
    source_artifact_id = $SourceArtifactId
    source_artifact_digest = $SourceArtifactDigest
    coordinator_repository = 'Snidget-lab/releases'
    coordinator_commit = $CoordinatorSha
    buyer_repository = $BuyerRepository
    buyer_release_url = $BuyerReleaseUrl
    candidate_index_sha256 = $CandidateIndexSha256
    product_id = $ProductId
    version = $Version
    seller_version = $SellerVersion
    license_keyring_fingerprint = $LicenseKeyringFingerprint
    buyer_artifact_key_fingerprint = $BuyerArtifactKeyFingerprint
    seller_artifact_key_fingerprint = $SellerArtifactKeyFingerprint
    update_keyring_fingerprint = $UpdateKeyringFingerprint
    update_manifest_key_id = $UpdateManifestKeyId
    archive_release_tag = $tag
    bundles = @($bundles)
}
$indexPath = Join-Path $outputPath 'archive-index.json'
[IO.File]::WriteAllText($indexPath, (($index | ConvertTo-Json -Depth 8) + "`n"), [Text.UTF8Encoding]::new($false))
Write-Output "Private archive bundles prepared and hashed for $SourceSha ($Version); no network action performed."
 -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Archive index must bind the separately configured buyer-only repository and canonical release URL.'
}

function Resolve-ReleaseDirectory([string]$Path, [string]$Role) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "$Role staging path must be a real directory, not a file or link."
    }
    return [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path).TrimEnd([char[]]@([char]92, [char]47))
}

function Test-PathContains([string]$Parent, [string]$Child) {
    $parentPath = [IO.Path]::GetFullPath($Parent).TrimEnd([char[]]@([char]92, [char]47))
    $childPath = [IO.Path]::GetFullPath($Child).TrimEnd([char[]]@([char]92, [char]47))
    return $childPath.Equals($parentPath, [StringComparison]::OrdinalIgnoreCase) -or
        $childPath.StartsWith($parentPath + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Provenance([string]$Path, [string]$Application, [string]$Sha, [string]$Ref,
    [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId, [string]$ExpectedLicenseKeyringFingerprint,
    [string]$ExpectedArtifactKeyFingerprint, [string]$ExpectedUpdateKeyringFingerprint,
    [string]$ExpectedUpdateManifestKeyId) {
    try {
        $provenance = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "The $Application release provenance is not valid JSON."
    }
    if ($provenance.schema_version -ne 7 -or
        $provenance.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $provenance.application -cne $Application -or
        $provenance.product_profile -cne $Application -or
        $provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $provenance.package_version -cne $PackageVersion -or
        $provenance.source_commit -cne $Sha -or
        $provenance.source_ref -cne $Ref -or
        $provenance.source_run_id -cne $SourceRunId -or
        $provenance.source_run_attempt -cne $SourceRunAttempt -or
        $provenance.source_artifact_id -cne $SourceArtifactId -or
        $provenance.source_artifact_digest -cne $SourceArtifactDigest -or
        $provenance.coordinator_repository -cne 'Snidget-lab/releases' -or
        $provenance.coordinator_commit -cne $CoordinatorSha -or
        $provenance.candidate_index_sha256 -cne $CandidateIndexSha256 -or
        $provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $provenance.fixture_only -ne $false) {
        throw "The $Application provenance does not match the exact verified source artifact and coordinator build."
    }
    if ($Application -ceq 'buyer') {
        if ($provenance.product_id -cne $ExpectedProductId -or
            $provenance.offline_public_keyring_fingerprint -cne $ExpectedLicenseKeyringFingerprint -or
            $provenance.update_manifest -cne 'update-manifest-v1.json' -or
            $provenance.update_manifest_keyring_fingerprint -cne $ExpectedUpdateKeyringFingerprint -or
            $provenance.update_manifest_key_id -cne $ExpectedUpdateManifestKeyId) {
            throw 'Buyer provenance lacks the expected product, license verifier fingerprint, or signed update manifest.'
        }
    } elseif ($null -ne $provenance.product_id -or $null -ne $provenance.update_manifest -or
        $null -ne $provenance.offline_public_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_key_id) {
        throw 'Seller provenance must not claim buyer licensing identity or update-feed metadata.'
    }
    if ($provenance.artifact_public_keys_fingerprint -cne $ExpectedArtifactKeyFingerprint) {
        throw "$Application provenance does not match the independently approved artifact verifier fingerprint."
    }
    return $provenance
}

function Get-ValidatedReleaseFiles([string]$Directory, [string]$Application, [string]$Sha,
    [string]$Ref, [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId,
    [string]$ExpectedLicenseKeyringFingerprint, [string]$ExpectedArtifactKeyFingerprint,
    [string]$ExpectedUpdateKeyringFingerprint, [string]$ExpectedUpdateManifestKeyId) {
    $entries = @(Get-ChildItem -LiteralPath $Directory -Force)
    if (@($entries | Where-Object { $_.PSIsContainer }).Count -gt 0) {
        throw "$Application staging must be flat; nested directories are not accepted."
    }
    if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
        throw "$Application staging must not contain links or reparse points."
    }
    $files = @($entries | Where-Object { -not $_.PSIsContainer })
    $prefix = if ($Application -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $msiName = "$prefix-$PackageVersion.msi"
    $msi = @($files | Where-Object Name -CEQ $msiName)
    $zip = @($files | Where-Object { $_.Name -cmatch "^$([regex]::Escape($prefix))-$([regex]::Escape($PackageVersion))-[0-9]{8}\.zip$" })
    $provenanceFiles = @($files | Where-Object Name -CEQ 'release-provenance.json')
    $manifestFiles = @($files | Where-Object Name -CEQ 'update-manifest-v1.json')
    $sumFiles = @($files | Where-Object Name -CEQ 'SHA256SUMS')
    if ($msi.Count -ne 1 -or $zip.Count -ne 1 -or $provenanceFiles.Count -ne 1 -or $sumFiles.Count -gt 1) {
        throw "$Application staging requires exactly one versioned MSI, dated ZIP, provenance file, and at most one SHA256SUMS."
    }
    if (($Application -ceq 'buyer' -and $manifestFiles.Count -ne 1) -or
        ($Application -ceq 'seller' -and $manifestFiles.Count -ne 0)) {
        throw 'Buyer staging requires one signed update manifest; seller staging must not contain one.'
    }
    $allowed = @($msiName, $zip[0].Name, 'release-provenance.json', 'SHA256SUMS')
    if ($Application -ceq 'buyer') { $allowed += 'update-manifest-v1.json' }
    $unexpected = @($files | Where-Object { $_.Name -cnotin $allowed })
    if ($unexpected.Count -gt 0) {
        throw "$Application staging contains a file outside its release allowlist: $($unexpected[0].Name)"
    }
    foreach ($file in $files) {
        $sensitiveName = $file.Name -match '(?i)key.vault|keyring|\.pdb$|\.map$|\.log$|\.pfx$|\.p12$|\.sqlite'
        if ($Application -ceq 'buyer' -and $file.Name -match '(?i)seller|license.manager') { $sensitiveName = $true }
        if ($sensitiveName) {
            throw "$Application staging contains a forbidden asset name: $($file.Name)"
        }
    }

    $provenance = Assert-Provenance -Path $provenanceFiles[0].FullName -Application $Application `
        -Sha $Sha -Ref $Ref -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
        -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
        -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
        -PackageVersion $PackageVersion -ExpectedProductId $ExpectedProductId `
        -ExpectedLicenseKeyringFingerprint $ExpectedLicenseKeyringFingerprint `
        -ExpectedArtifactKeyFingerprint $ExpectedArtifactKeyFingerprint `
        -ExpectedUpdateKeyringFingerprint $ExpectedUpdateKeyringFingerprint `
        -ExpectedUpdateManifestKeyId $ExpectedUpdateManifestKeyId
    $records = @{}
    foreach ($record in @($provenance.artifacts)) {
        if ($record.name -isnot [string] -or $record.name -match '[\\/:\x00-\x1f]' -or
            $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$record.size_bytes -le 0 -or
            $record.name -ceq 'release-provenance.json' -or $records.ContainsKey($record.name)) {
            throw "$Application provenance contains an invalid or duplicate asset record."
        }
        $records[$record.name] = $record
    }
    $boundFiles = @($msi[0], $zip[0]) + $manifestFiles
    foreach ($file in $boundFiles) {
        if (-not $records.ContainsKey($file.Name)) {
            throw "$Application provenance does not bind staged file '$($file.Name)'."
        }
        $record = $records[$file.Name]
        if ($file.Length -ne [long]$record.size_bytes -or (Get-FileSha256 $file.FullName) -cne $record.sha256) {
            throw "$Application staged file '$($file.Name)' differs from its provenance digest or size."
        }
        $requiredSignature = if ($file.Extension -ceq '.msi') { @('Valid', 'PinnedSelfSigned') }
            elseif ($file.Extension -ceq '.zip') { @('ContainedSignedExecutable') }
            else { @('Ed25519SignedUpdateManifest') }
        if ($record.authenticode -cnotin $requiredSignature) {
            throw "$Application provenance does not record the expected signature status for '$($file.Name)'."
        }
    }
    if ($sumFiles.Count -eq 1) {
        $sumInputs = @($msi[0], $zip[0]) + @($manifestFiles) + @($provenanceFiles)
        $expectedLines = @($sumInputs | Sort-Object Name | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
        $actualLines = @(Get-Content -LiteralPath $sumFiles[0].FullName)
        if ($actualLines.Count -ne $expectedLines.Count -or ($actualLines -join "`n") -cne ($expectedLines -join "`n")) {
            throw "$Application SHA256SUMS does not match the allowlisted staged files."
        }
    }

    return [pscustomobject]@{
        Directory = $Directory
        Application = $Application
        Files = @($files | Sort-Object Name)
        Provenance = $provenance
        ProvenanceSha256 = Get-FileSha256 $provenanceFiles[0].FullName
    }
}

if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Source SHA must be a full lowercase 40-character commit ID.' }
if ($CoordinatorSha -cnotmatch '^[0-9a-f]{40}$' -or $CandidateIndexSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Coordinator SHA and candidate-index SHA-256 must use canonical lowercase formats.'
}
if ($ProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$') { throw 'Product ID must be a canonical, nonzero lowercase 32-character ID.' }
if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Version must be canonical stable X.Y.Z.' }
if ($SellerVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Seller version must be canonical stable X.Y.Z.' }
if ($SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $SourceArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceArtifactDigest -cnotmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Source run, attempt, artifact ID, and GitHub artifact digest must use canonical formats.'
}
if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
    throw 'Approved public key fingerprints and update key ID must use their canonical formats.'
}

$buyerRoot = Resolve-ReleaseDirectory -Path $BuyerDirectory -Role 'Buyer'
$sellerRoot = Resolve-ReleaseDirectory -Path $SellerDirectory -Role 'Seller'
$outputPath = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd([char[]]@([char]92, [char]47))
if ((Test-PathContains $buyerRoot $sellerRoot) -or (Test-PathContains $sellerRoot $buyerRoot) -or
    (Test-PathContains $buyerRoot $outputPath) -or (Test-PathContains $outputPath $buyerRoot) -or
    (Test-PathContains $sellerRoot $outputPath) -or (Test-PathContains $outputPath $sellerRoot)) {
    throw 'Buyer, seller, and archive output directories must be separate, non-overlapping paths.'
}

$buyer = Get-ValidatedReleaseFiles -Directory $buyerRoot -Application 'buyer' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $Version -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $BuyerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId
$seller = Get-ValidatedReleaseFiles -Directory $sellerRoot -Application 'seller' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $SellerVersion -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $SellerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId

if (Test-Path -LiteralPath $outputPath) {
    $outputItem = Get-Item -LiteralPath $outputPath -Force
    if (-not $outputItem.PSIsContainer -or ($outputItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Archive output path must be a real directory, not a file or link.'
    }
    if (@(Get-ChildItem -LiteralPath $outputPath -Force).Count -ne 0) {
        throw 'Archive output directory must be empty so stale bundles cannot be reused.'
    }
} else {
    New-Item -ItemType Directory -Path $outputPath | Out-Null
}

$tag = "heat3-$ProductId-v$Version-lm-v$SellerVersion-$($SourceSha.Substring(0, 12))-r$SourceRunId"
$bundleSpecs = @(
    [pscustomobject]@{ Release = $buyer; Name = "$tag-buyer.zip" },
    [pscustomobject]@{ Release = $seller; Name = "$tag-seller.zip" }
)
$bundles = foreach ($spec in $bundleSpecs) {
    $destination = Join-Path $outputPath $spec.Name
    $paths = @($spec.Release.Files | ForEach-Object { $_.FullName })
    Compress-Archive -LiteralPath $paths -DestinationPath $destination -CompressionLevel Optimal
    $bundle = Get-Item -LiteralPath $destination
    [pscustomobject]@{
        product_profile = $spec.Release.Application
        name = $bundle.Name
        sha256 = Get-FileSha256 $bundle.FullName
        size_bytes = $bundle.Length
        provenance_sha256 = $spec.Release.ProvenanceSha256
        files = @($spec.Release.Files | ForEach-Object {
            [pscustomobject]@{ name = $_.Name; sha256 = Get-FileSha256 $_.FullName; size_bytes = $_.Length }
        })
    }
}

$index = [ordered]@{
    schema_version = 3
    source_repository = 'Snidget-lab/heat-toolkit'
    source_ref = $SourceRef
    source_commit = $SourceSha
    source_run_id = $SourceRunId
    source_run_attempt = $SourceRunAttempt
    source_artifact_id = $SourceArtifactId
    source_artifact_digest = $SourceArtifactDigest
    coordinator_repository = 'Snidget-lab/releases'
    coordinator_commit = $CoordinatorSha
    candidate_index_sha256 = $CandidateIndexSha256
    product_id = $ProductId
    version = $Version
    seller_version = $SellerVersion
    license_keyring_fingerprint = $LicenseKeyringFingerprint
    buyer_artifact_key_fingerprint = $BuyerArtifactKeyFingerprint
    seller_artifact_key_fingerprint = $SellerArtifactKeyFingerprint
    update_keyring_fingerprint = $UpdateKeyringFingerprint
    update_manifest_key_id = $UpdateManifestKeyId
    archive_release_tag = $tag
    bundles = @($bundles)
}
$indexPath = Join-Path $outputPath 'archive-index.json'
[IO.File]::WriteAllText($indexPath, (($index | ConvertTo-Json -Depth 8) + "`n"), [Text.UTF8Encoding]::new($false))
Write-Output "Private archive bundles prepared and hashed for $SourceSha ($Version); no network action performed."
 -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Archive index must bind the separately configured buyer-only repository and canonical release URL.'
}

function Resolve-ReleaseDirectory([string]$Path, [string]$Role) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "$Role staging path must be a real directory, not a file or link."
    }
    return [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path).TrimEnd([char[]]@([char]92, [char]47))
}

function Test-PathContains([string]$Parent, [string]$Child) {
    $parentPath = [IO.Path]::GetFullPath($Parent).TrimEnd([char[]]@([char]92, [char]47))
    $childPath = [IO.Path]::GetFullPath($Child).TrimEnd([char[]]@([char]92, [char]47))
    return $childPath.Equals($parentPath, [StringComparison]::OrdinalIgnoreCase) -or
        $childPath.StartsWith($parentPath + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Provenance([string]$Path, [string]$Application, [string]$Sha, [string]$Ref,
    [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId, [string]$ExpectedLicenseKeyringFingerprint,
    [string]$ExpectedArtifactKeyFingerprint, [string]$ExpectedUpdateKeyringFingerprint,
    [string]$ExpectedUpdateManifestKeyId) {
    try {
        $provenance = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "The $Application release provenance is not valid JSON."
    }
    if ($provenance.schema_version -ne 7 -or
        $provenance.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $provenance.application -cne $Application -or
        $provenance.product_profile -cne $Application -or
        $provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $provenance.package_version -cne $PackageVersion -or
        $provenance.source_commit -cne $Sha -or
        $provenance.source_ref -cne $Ref -or
        $provenance.source_run_id -cne $SourceRunId -or
        $provenance.source_run_attempt -cne $SourceRunAttempt -or
        $provenance.source_artifact_id -cne $SourceArtifactId -or
        $provenance.source_artifact_digest -cne $SourceArtifactDigest -or
        $provenance.coordinator_repository -cne 'Snidget-lab/releases' -or
        $provenance.coordinator_commit -cne $CoordinatorSha -or
        $provenance.candidate_index_sha256 -cne $CandidateIndexSha256 -or
        $provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $provenance.fixture_only -ne $false) {
        throw "The $Application provenance does not match the exact verified source artifact and coordinator build."
    }
    if ($Application -ceq 'buyer') {
        if ($provenance.product_id -cne $ExpectedProductId -or
            $provenance.offline_public_keyring_fingerprint -cne $ExpectedLicenseKeyringFingerprint -or
            $provenance.update_manifest -cne 'update-manifest-v1.json' -or
            $provenance.update_manifest_keyring_fingerprint -cne $ExpectedUpdateKeyringFingerprint -or
            $provenance.update_manifest_key_id -cne $ExpectedUpdateManifestKeyId) {
            throw 'Buyer provenance lacks the expected product, license verifier fingerprint, or signed update manifest.'
        }
    } elseif ($null -ne $provenance.product_id -or $null -ne $provenance.update_manifest -or
        $null -ne $provenance.offline_public_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_key_id) {
        throw 'Seller provenance must not claim buyer licensing identity or update-feed metadata.'
    }
    if ($provenance.artifact_public_keys_fingerprint -cne $ExpectedArtifactKeyFingerprint) {
        throw "$Application provenance does not match the independently approved artifact verifier fingerprint."
    }
    return $provenance
}

function Get-ValidatedReleaseFiles([string]$Directory, [string]$Application, [string]$Sha,
    [string]$Ref, [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId,
    [string]$ExpectedLicenseKeyringFingerprint, [string]$ExpectedArtifactKeyFingerprint,
    [string]$ExpectedUpdateKeyringFingerprint, [string]$ExpectedUpdateManifestKeyId) {
    $entries = @(Get-ChildItem -LiteralPath $Directory -Force)
    if (@($entries | Where-Object { $_.PSIsContainer }).Count -gt 0) {
        throw "$Application staging must be flat; nested directories are not accepted."
    }
    if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
        throw "$Application staging must not contain links or reparse points."
    }
    $files = @($entries | Where-Object { -not $_.PSIsContainer })
    $prefix = if ($Application -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $msiName = "$prefix-$PackageVersion.msi"
    $msi = @($files | Where-Object Name -CEQ $msiName)
    $zip = @($files | Where-Object { $_.Name -cmatch "^$([regex]::Escape($prefix))-$([regex]::Escape($PackageVersion))-[0-9]{8}\.zip$" })
    $provenanceFiles = @($files | Where-Object Name -CEQ 'release-provenance.json')
    $manifestFiles = @($files | Where-Object Name -CEQ 'update-manifest-v1.json')
    $sumFiles = @($files | Where-Object Name -CEQ 'SHA256SUMS')
    if ($msi.Count -ne 1 -or $zip.Count -ne 1 -or $provenanceFiles.Count -ne 1 -or $sumFiles.Count -gt 1) {
        throw "$Application staging requires exactly one versioned MSI, dated ZIP, provenance file, and at most one SHA256SUMS."
    }
    if (($Application -ceq 'buyer' -and $manifestFiles.Count -ne 1) -or
        ($Application -ceq 'seller' -and $manifestFiles.Count -ne 0)) {
        throw 'Buyer staging requires one signed update manifest; seller staging must not contain one.'
    }
    $allowed = @($msiName, $zip[0].Name, 'release-provenance.json', 'SHA256SUMS')
    if ($Application -ceq 'buyer') { $allowed += 'update-manifest-v1.json' }
    $unexpected = @($files | Where-Object { $_.Name -cnotin $allowed })
    if ($unexpected.Count -gt 0) {
        throw "$Application staging contains a file outside its release allowlist: $($unexpected[0].Name)"
    }
    foreach ($file in $files) {
        $sensitiveName = $file.Name -match '(?i)key.vault|keyring|\.pdb$|\.map$|\.log$|\.pfx$|\.p12$|\.sqlite'
        if ($Application -ceq 'buyer' -and $file.Name -match '(?i)seller|license.manager') { $sensitiveName = $true }
        if ($sensitiveName) {
            throw "$Application staging contains a forbidden asset name: $($file.Name)"
        }
    }

    $provenance = Assert-Provenance -Path $provenanceFiles[0].FullName -Application $Application `
        -Sha $Sha -Ref $Ref -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
        -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
        -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
        -PackageVersion $PackageVersion -ExpectedProductId $ExpectedProductId `
        -ExpectedLicenseKeyringFingerprint $ExpectedLicenseKeyringFingerprint `
        -ExpectedArtifactKeyFingerprint $ExpectedArtifactKeyFingerprint `
        -ExpectedUpdateKeyringFingerprint $ExpectedUpdateKeyringFingerprint `
        -ExpectedUpdateManifestKeyId $ExpectedUpdateManifestKeyId
    $records = @{}
    foreach ($record in @($provenance.artifacts)) {
        if ($record.name -isnot [string] -or $record.name -match '[\\/:\x00-\x1f]' -or
            $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$record.size_bytes -le 0 -or
            $record.name -ceq 'release-provenance.json' -or $records.ContainsKey($record.name)) {
            throw "$Application provenance contains an invalid or duplicate asset record."
        }
        $records[$record.name] = $record
    }
    $boundFiles = @($msi[0], $zip[0]) + $manifestFiles
    foreach ($file in $boundFiles) {
        if (-not $records.ContainsKey($file.Name)) {
            throw "$Application provenance does not bind staged file '$($file.Name)'."
        }
        $record = $records[$file.Name]
        if ($file.Length -ne [long]$record.size_bytes -or (Get-FileSha256 $file.FullName) -cne $record.sha256) {
            throw "$Application staged file '$($file.Name)' differs from its provenance digest or size."
        }
        $requiredSignature = if ($file.Extension -ceq '.msi') { @('Valid', 'PinnedSelfSigned') }
            elseif ($file.Extension -ceq '.zip') { @('ContainedSignedExecutable') }
            else { @('Ed25519SignedUpdateManifest') }
        if ($record.authenticode -cnotin $requiredSignature) {
            throw "$Application provenance does not record the expected signature status for '$($file.Name)'."
        }
    }
    if ($sumFiles.Count -eq 1) {
        $sumInputs = @($msi[0], $zip[0]) + @($manifestFiles) + @($provenanceFiles)
        $expectedLines = @($sumInputs | Sort-Object Name | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
        $actualLines = @(Get-Content -LiteralPath $sumFiles[0].FullName)
        if ($actualLines.Count -ne $expectedLines.Count -or ($actualLines -join "`n") -cne ($expectedLines -join "`n")) {
            throw "$Application SHA256SUMS does not match the allowlisted staged files."
        }
    }

    return [pscustomobject]@{
        Directory = $Directory
        Application = $Application
        Files = @($files | Sort-Object Name)
        Provenance = $provenance
        ProvenanceSha256 = Get-FileSha256 $provenanceFiles[0].FullName
    }
}

if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Source SHA must be a full lowercase 40-character commit ID.' }
if ($CoordinatorSha -cnotmatch '^[0-9a-f]{40}$' -or $CandidateIndexSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Coordinator SHA and candidate-index SHA-256 must use canonical lowercase formats.'
}
if ($ProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$') { throw 'Product ID must be a canonical, nonzero lowercase 32-character ID.' }
if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Version must be canonical stable X.Y.Z.' }
if ($SellerVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Seller version must be canonical stable X.Y.Z.' }
if ($SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $SourceArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceArtifactDigest -cnotmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Source run, attempt, artifact ID, and GitHub artifact digest must use canonical formats.'
}
if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
    throw 'Approved public key fingerprints and update key ID must use their canonical formats.'
}

$buyerRoot = Resolve-ReleaseDirectory -Path $BuyerDirectory -Role 'Buyer'
$sellerRoot = Resolve-ReleaseDirectory -Path $SellerDirectory -Role 'Seller'
$outputPath = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd([char[]]@([char]92, [char]47))
if ((Test-PathContains $buyerRoot $sellerRoot) -or (Test-PathContains $sellerRoot $buyerRoot) -or
    (Test-PathContains $buyerRoot $outputPath) -or (Test-PathContains $outputPath $buyerRoot) -or
    (Test-PathContains $sellerRoot $outputPath) -or (Test-PathContains $outputPath $sellerRoot)) {
    throw 'Buyer, seller, and archive output directories must be separate, non-overlapping paths.'
}

$buyer = Get-ValidatedReleaseFiles -Directory $buyerRoot -Application 'buyer' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $Version -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $BuyerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId
$seller = Get-ValidatedReleaseFiles -Directory $sellerRoot -Application 'seller' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $SellerVersion -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $SellerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId

if (Test-Path -LiteralPath $outputPath) {
    $outputItem = Get-Item -LiteralPath $outputPath -Force
    if (-not $outputItem.PSIsContainer -or ($outputItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Archive output path must be a real directory, not a file or link.'
    }
    if (@(Get-ChildItem -LiteralPath $outputPath -Force).Count -ne 0) {
        throw 'Archive output directory must be empty so stale bundles cannot be reused.'
    }
} else {
    New-Item -ItemType Directory -Path $outputPath | Out-Null
}

$tag = "heat3-$ProductId-v$Version-lm-v$SellerVersion-$($SourceSha.Substring(0, 12))-r$SourceRunId"
$bundleSpecs = @(
    [pscustomobject]@{ Release = $buyer; Name = "$tag-buyer.zip" },
    [pscustomobject]@{ Release = $seller; Name = "$tag-seller.zip" }
)
$bundles = foreach ($spec in $bundleSpecs) {
    $destination = Join-Path $outputPath $spec.Name
    $paths = @($spec.Release.Files | ForEach-Object { $_.FullName })
    Compress-Archive -LiteralPath $paths -DestinationPath $destination -CompressionLevel Optimal
    $bundle = Get-Item -LiteralPath $destination
    [pscustomobject]@{
        product_profile = $spec.Release.Application
        name = $bundle.Name
        sha256 = Get-FileSha256 $bundle.FullName
        size_bytes = $bundle.Length
        provenance_sha256 = $spec.Release.ProvenanceSha256
        files = @($spec.Release.Files | ForEach-Object {
            [pscustomobject]@{ name = $_.Name; sha256 = Get-FileSha256 $_.FullName; size_bytes = $_.Length }
        })
    }
}

$index = [ordered]@{
    schema_version = 4
    source_repository = 'Snidget-lab/heat-toolkit'
    source_ref = $SourceRef
    source_commit = $SourceSha
    source_run_id = $SourceRunId
    source_run_attempt = $SourceRunAttempt
    source_artifact_id = $SourceArtifactId
    source_artifact_digest = $SourceArtifactDigest
    coordinator_repository = 'Snidget-lab/releases'
    coordinator_commit = $CoordinatorSha
    buyer_repository = $BuyerRepository
    buyer_release_url = $BuyerReleaseUrl
    candidate_index_sha256 = $CandidateIndexSha256
    product_id = $ProductId
    version = $Version
    seller_version = $SellerVersion
    license_keyring_fingerprint = $LicenseKeyringFingerprint
    buyer_artifact_key_fingerprint = $BuyerArtifactKeyFingerprint
    seller_artifact_key_fingerprint = $SellerArtifactKeyFingerprint
    update_keyring_fingerprint = $UpdateKeyringFingerprint
    update_manifest_key_id = $UpdateManifestKeyId
    archive_release_tag = $tag
    bundles = @($bundles)
}
$indexPath = Join-Path $outputPath 'archive-index.json'
[IO.File]::WriteAllText($indexPath, (($index | ConvertTo-Json -Depth 8) + "`n"), [Text.UTF8Encoding]::new($false))
Write-Output "Private archive bundles prepared and hashed for $SourceSha ($Version); no network action performed."
 -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Archive index must bind the separately configured buyer-only repository and canonical release URL.'
}

function Resolve-ReleaseDirectory([string]$Path, [string]$Role) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "$Role staging path must be a real directory, not a file or link."
    }
    return [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path).TrimEnd([char[]]@([char]92, [char]47))
}

function Test-PathContains([string]$Parent, [string]$Child) {
    $parentPath = [IO.Path]::GetFullPath($Parent).TrimEnd([char[]]@([char]92, [char]47))
    $childPath = [IO.Path]::GetFullPath($Child).TrimEnd([char[]]@([char]92, [char]47))
    return $childPath.Equals($parentPath, [StringComparison]::OrdinalIgnoreCase) -or
        $childPath.StartsWith($parentPath + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Provenance([string]$Path, [string]$Application, [string]$Sha, [string]$Ref,
    [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId, [string]$ExpectedLicenseKeyringFingerprint,
    [string]$ExpectedArtifactKeyFingerprint, [string]$ExpectedUpdateKeyringFingerprint,
    [string]$ExpectedUpdateManifestKeyId) {
    try {
        $provenance = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "The $Application release provenance is not valid JSON."
    }
    if ($provenance.schema_version -ne 7 -or
        $provenance.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $provenance.application -cne $Application -or
        $provenance.product_profile -cne $Application -or
        $provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $provenance.package_version -cne $PackageVersion -or
        $provenance.source_commit -cne $Sha -or
        $provenance.source_ref -cne $Ref -or
        $provenance.source_run_id -cne $SourceRunId -or
        $provenance.source_run_attempt -cne $SourceRunAttempt -or
        $provenance.source_artifact_id -cne $SourceArtifactId -or
        $provenance.source_artifact_digest -cne $SourceArtifactDigest -or
        $provenance.coordinator_repository -cne 'Snidget-lab/releases' -or
        $provenance.coordinator_commit -cne $CoordinatorSha -or
        $provenance.candidate_index_sha256 -cne $CandidateIndexSha256 -or
        $provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $provenance.fixture_only -ne $false) {
        throw "The $Application provenance does not match the exact verified source artifact and coordinator build."
    }
    if ($Application -ceq 'buyer') {
        if ($provenance.product_id -cne $ExpectedProductId -or
            $provenance.offline_public_keyring_fingerprint -cne $ExpectedLicenseKeyringFingerprint -or
            $provenance.update_manifest -cne 'update-manifest-v1.json' -or
            $provenance.update_manifest_keyring_fingerprint -cne $ExpectedUpdateKeyringFingerprint -or
            $provenance.update_manifest_key_id -cne $ExpectedUpdateManifestKeyId) {
            throw 'Buyer provenance lacks the expected product, license verifier fingerprint, or signed update manifest.'
        }
    } elseif ($null -ne $provenance.product_id -or $null -ne $provenance.update_manifest -or
        $null -ne $provenance.offline_public_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_keyring_fingerprint -or
        $null -ne $provenance.update_manifest_key_id) {
        throw 'Seller provenance must not claim buyer licensing identity or update-feed metadata.'
    }
    if ($provenance.artifact_public_keys_fingerprint -cne $ExpectedArtifactKeyFingerprint) {
        throw "$Application provenance does not match the independently approved artifact verifier fingerprint."
    }
    return $provenance
}

function Get-ValidatedReleaseFiles([string]$Directory, [string]$Application, [string]$Sha,
    [string]$Ref, [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$PackageVersion, [string]$ExpectedProductId,
    [string]$ExpectedLicenseKeyringFingerprint, [string]$ExpectedArtifactKeyFingerprint,
    [string]$ExpectedUpdateKeyringFingerprint, [string]$ExpectedUpdateManifestKeyId) {
    $entries = @(Get-ChildItem -LiteralPath $Directory -Force)
    if (@($entries | Where-Object { $_.PSIsContainer }).Count -gt 0) {
        throw "$Application staging must be flat; nested directories are not accepted."
    }
    if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
        throw "$Application staging must not contain links or reparse points."
    }
    $files = @($entries | Where-Object { -not $_.PSIsContainer })
    $prefix = if ($Application -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $msiName = "$prefix-$PackageVersion.msi"
    $msi = @($files | Where-Object Name -CEQ $msiName)
    $zip = @($files | Where-Object { $_.Name -cmatch "^$([regex]::Escape($prefix))-$([regex]::Escape($PackageVersion))-[0-9]{8}\.zip$" })
    $provenanceFiles = @($files | Where-Object Name -CEQ 'release-provenance.json')
    $manifestFiles = @($files | Where-Object Name -CEQ 'update-manifest-v1.json')
    $sumFiles = @($files | Where-Object Name -CEQ 'SHA256SUMS')
    if ($msi.Count -ne 1 -or $zip.Count -ne 1 -or $provenanceFiles.Count -ne 1 -or $sumFiles.Count -gt 1) {
        throw "$Application staging requires exactly one versioned MSI, dated ZIP, provenance file, and at most one SHA256SUMS."
    }
    if (($Application -ceq 'buyer' -and $manifestFiles.Count -ne 1) -or
        ($Application -ceq 'seller' -and $manifestFiles.Count -ne 0)) {
        throw 'Buyer staging requires one signed update manifest; seller staging must not contain one.'
    }
    $allowed = @($msiName, $zip[0].Name, 'release-provenance.json', 'SHA256SUMS')
    if ($Application -ceq 'buyer') { $allowed += 'update-manifest-v1.json' }
    $unexpected = @($files | Where-Object { $_.Name -cnotin $allowed })
    if ($unexpected.Count -gt 0) {
        throw "$Application staging contains a file outside its release allowlist: $($unexpected[0].Name)"
    }
    foreach ($file in $files) {
        $sensitiveName = $file.Name -match '(?i)key.vault|keyring|\.pdb$|\.map$|\.log$|\.pfx$|\.p12$|\.sqlite'
        if ($Application -ceq 'buyer' -and $file.Name -match '(?i)seller|license.manager') { $sensitiveName = $true }
        if ($sensitiveName) {
            throw "$Application staging contains a forbidden asset name: $($file.Name)"
        }
    }

    $provenance = Assert-Provenance -Path $provenanceFiles[0].FullName -Application $Application `
        -Sha $Sha -Ref $Ref -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
        -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
        -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
        -PackageVersion $PackageVersion -ExpectedProductId $ExpectedProductId `
        -ExpectedLicenseKeyringFingerprint $ExpectedLicenseKeyringFingerprint `
        -ExpectedArtifactKeyFingerprint $ExpectedArtifactKeyFingerprint `
        -ExpectedUpdateKeyringFingerprint $ExpectedUpdateKeyringFingerprint `
        -ExpectedUpdateManifestKeyId $ExpectedUpdateManifestKeyId
    $records = @{}
    foreach ($record in @($provenance.artifacts)) {
        if ($record.name -isnot [string] -or $record.name -match '[\\/:\x00-\x1f]' -or
            $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$record.size_bytes -le 0 -or
            $record.name -ceq 'release-provenance.json' -or $records.ContainsKey($record.name)) {
            throw "$Application provenance contains an invalid or duplicate asset record."
        }
        $records[$record.name] = $record
    }
    $boundFiles = @($msi[0], $zip[0]) + $manifestFiles
    foreach ($file in $boundFiles) {
        if (-not $records.ContainsKey($file.Name)) {
            throw "$Application provenance does not bind staged file '$($file.Name)'."
        }
        $record = $records[$file.Name]
        if ($file.Length -ne [long]$record.size_bytes -or (Get-FileSha256 $file.FullName) -cne $record.sha256) {
            throw "$Application staged file '$($file.Name)' differs from its provenance digest or size."
        }
        $requiredSignature = if ($file.Extension -ceq '.msi') { @('Valid', 'PinnedSelfSigned') }
            elseif ($file.Extension -ceq '.zip') { @('ContainedSignedExecutable') }
            else { @('Ed25519SignedUpdateManifest') }
        if ($record.authenticode -cnotin $requiredSignature) {
            throw "$Application provenance does not record the expected signature status for '$($file.Name)'."
        }
    }
    if ($sumFiles.Count -eq 1) {
        $sumInputs = @($msi[0], $zip[0]) + @($manifestFiles) + @($provenanceFiles)
        $expectedLines = @($sumInputs | Sort-Object Name | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
        $actualLines = @(Get-Content -LiteralPath $sumFiles[0].FullName)
        if ($actualLines.Count -ne $expectedLines.Count -or ($actualLines -join "`n") -cne ($expectedLines -join "`n")) {
            throw "$Application SHA256SUMS does not match the allowlisted staged files."
        }
    }

    return [pscustomobject]@{
        Directory = $Directory
        Application = $Application
        Files = @($files | Sort-Object Name)
        Provenance = $provenance
        ProvenanceSha256 = Get-FileSha256 $provenanceFiles[0].FullName
    }
}

if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'Source SHA must be a full lowercase 40-character commit ID.' }
if ($CoordinatorSha -cnotmatch '^[0-9a-f]{40}$' -or $CandidateIndexSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Coordinator SHA and candidate-index SHA-256 must use canonical lowercase formats.'
}
if ($ProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$') { throw 'Product ID must be a canonical, nonzero lowercase 32-character ID.' }
if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Version must be canonical stable X.Y.Z.' }
if ($SellerVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Seller version must be canonical stable X.Y.Z.' }
if ($SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $SourceArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceArtifactDigest -cnotmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Source run, attempt, artifact ID, and GitHub artifact digest must use canonical formats.'
}
if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
    throw 'Approved public key fingerprints and update key ID must use their canonical formats.'
}

$buyerRoot = Resolve-ReleaseDirectory -Path $BuyerDirectory -Role 'Buyer'
$sellerRoot = Resolve-ReleaseDirectory -Path $SellerDirectory -Role 'Seller'
$outputPath = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd([char[]]@([char]92, [char]47))
if ((Test-PathContains $buyerRoot $sellerRoot) -or (Test-PathContains $sellerRoot $buyerRoot) -or
    (Test-PathContains $buyerRoot $outputPath) -or (Test-PathContains $outputPath $buyerRoot) -or
    (Test-PathContains $sellerRoot $outputPath) -or (Test-PathContains $outputPath $sellerRoot)) {
    throw 'Buyer, seller, and archive output directories must be separate, non-overlapping paths.'
}

$buyer = Get-ValidatedReleaseFiles -Directory $buyerRoot -Application 'buyer' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $Version -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $BuyerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId
$seller = Get-ValidatedReleaseFiles -Directory $sellerRoot -Application 'seller' -Sha $SourceSha `
    -Ref $SourceRef -SourceRunId $SourceRunId -SourceRunAttempt $SourceRunAttempt `
    -SourceArtifactId $SourceArtifactId -SourceArtifactDigest $SourceArtifactDigest `
    -CoordinatorSha $CoordinatorSha -CandidateIndexSha256 $CandidateIndexSha256 `
    -PackageVersion $SellerVersion -ExpectedProductId $ProductId `
    -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
    -ExpectedArtifactKeyFingerprint $SellerArtifactKeyFingerprint `
    -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
    -ExpectedUpdateManifestKeyId $UpdateManifestKeyId

if (Test-Path -LiteralPath $outputPath) {
    $outputItem = Get-Item -LiteralPath $outputPath -Force
    if (-not $outputItem.PSIsContainer -or ($outputItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Archive output path must be a real directory, not a file or link.'
    }
    if (@(Get-ChildItem -LiteralPath $outputPath -Force).Count -ne 0) {
        throw 'Archive output directory must be empty so stale bundles cannot be reused.'
    }
} else {
    New-Item -ItemType Directory -Path $outputPath | Out-Null
}

$tag = "heat3-$ProductId-v$Version-lm-v$SellerVersion-$($SourceSha.Substring(0, 12))-r$SourceRunId"
$bundleSpecs = @(
    [pscustomobject]@{ Release = $buyer; Name = "$tag-buyer.zip" },
    [pscustomobject]@{ Release = $seller; Name = "$tag-seller.zip" }
)
$bundles = foreach ($spec in $bundleSpecs) {
    $destination = Join-Path $outputPath $spec.Name
    $paths = @($spec.Release.Files | ForEach-Object { $_.FullName })
    Compress-Archive -LiteralPath $paths -DestinationPath $destination -CompressionLevel Optimal
    $bundle = Get-Item -LiteralPath $destination
    [pscustomobject]@{
        product_profile = $spec.Release.Application
        name = $bundle.Name
        sha256 = Get-FileSha256 $bundle.FullName
        size_bytes = $bundle.Length
        provenance_sha256 = $spec.Release.ProvenanceSha256
        files = @($spec.Release.Files | ForEach-Object {
            [pscustomobject]@{ name = $_.Name; sha256 = Get-FileSha256 $_.FullName; size_bytes = $_.Length }
        })
    }
}

$index = [ordered]@{
    schema_version = 3
    source_repository = 'Snidget-lab/heat-toolkit'
    source_ref = $SourceRef
    source_commit = $SourceSha
    source_run_id = $SourceRunId
    source_run_attempt = $SourceRunAttempt
    source_artifact_id = $SourceArtifactId
    source_artifact_digest = $SourceArtifactDigest
    coordinator_repository = 'Snidget-lab/releases'
    coordinator_commit = $CoordinatorSha
    candidate_index_sha256 = $CandidateIndexSha256
    product_id = $ProductId
    version = $Version
    seller_version = $SellerVersion
    license_keyring_fingerprint = $LicenseKeyringFingerprint
    buyer_artifact_key_fingerprint = $BuyerArtifactKeyFingerprint
    seller_artifact_key_fingerprint = $SellerArtifactKeyFingerprint
    update_keyring_fingerprint = $UpdateKeyringFingerprint
    update_manifest_key_id = $UpdateManifestKeyId
    archive_release_tag = $tag
    bundles = @($bundles)
}
$indexPath = Join-Path $outputPath 'archive-index.json'
[IO.File]::WriteAllText($indexPath, (($index | ConvertTo-Json -Depth 8) + "`n"), [Text.UTF8Encoding]::new($false))
Write-Output "Private archive bundles prepared and hashed for $SourceSha ($Version); no network action performed."
