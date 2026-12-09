param(
    [Parameter(Mandatory = $true)][string]$CandidateDirectory,
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [Parameter(Mandatory = $true)][string]$SourceSha,
    [Parameter(Mandatory = $true)][string]$SourceRunId,
    [Parameter(Mandatory = $true)][string]$SourceRunAttempt,
    [Parameter(Mandatory = $true)][string]$SourceArtifactId,
    [Parameter(Mandatory = $true)][string]$SourceArtifactDigest,
    [Parameter(Mandatory = $true)][string]$ExpectedCandidateIndexSha256,
    [Parameter(Mandatory = $true)][string]$CoordinatorSha,
    [Parameter(Mandatory = $true)][string]$ExpectedProductId,
    [Parameter(Mandatory = $true)][string]$LicensePublicKeyring,
    [Parameter(Mandatory = $true)][string]$LicenseKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactPublicKeys,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactKeyId,
    [Parameter(Mandatory = $true)][string]$SellerArtifactPublicKeys,
    [Parameter(Mandatory = $true)][string]$SellerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$SellerArtifactKeyId,
    [Parameter(Mandatory = $true)][string]$UpdatePublicKeyring,
    [Parameter(Mandatory = $true)][string]$UpdateKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdatePrimaryKeyId,
    [Parameter(Mandatory = $true)][string]$BuyerRepository,
    [Parameter(Mandatory = $true)][string]$BuyerReleaseUrl,
    [string]$ArchiveDate = (Get-Date -Format 'yyyyMMdd'),
    [string]$WixRoot = $env:WIX,
    [string]$ArtifactSignerPath = (Join-Path $PSScriptRoot 'heat3-artifact-sign\target\release\heat3-artifact-sign.exe'),
    [string]$UpdateManifestSignerPath = (Join-Path $PSScriptRoot 'heat3-update-manifest\target\release\heat3-update-manifest.exe'),
    [string]$CandidateValidatorPath = (Join-Path $PSScriptRoot 'assert-private-candidate-artifact.ps1'),
    [string]$AuthenticodeSignerPath = (Join-Path $PSScriptRoot 'sign-authenticode.ps1'),
    [string]$PackageBuilderPath = (Join-Path $PSScriptRoot 'build-product-packages.ps1'),
    [switch]$FixtureOnly
)

$ErrorActionPreference = 'Stop'
if ($BuyerRepository -cnotmatch '^Snidget-lab/[A-Za-z0-9._-]{1,100}\z' -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Buyer update manifest destination must be the separately configured buyer-only repository and canonical release URL.'
}
$allowedUrlRules = "github.com|/$BuyerRepository/releases/"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'HEAT3 candidate composition requires Windows.'
}
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$' -or
    $SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $SourceArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceArtifactDigest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $ExpectedCandidateIndexSha256 -cnotmatch '^[0-9a-f]{64}$' -or
    $CoordinatorSha -cnotmatch '^[0-9a-f]{40}$' -or
    $ExpectedProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$' -or
    $ArchiveDate -cnotmatch '^[0-9]{8}$') {
    throw 'Candidate, coordinator, product, or archive identity values are not canonical.'
}
if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $BuyerArtifactKeyId -cnotmatch '^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$' -or
    $SellerArtifactKeyId -cnotmatch '^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$' -or
    $UpdatePrimaryKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
    throw 'Approved public-key fingerprints or key IDs are not canonical.'
}

function Resolve-RegularFile([string]$Path, [string]$Role) {
    if (-not [IO.Path]::IsPathRooted($Path)) { throw "$Role path must be absolute." }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -le 0 -or $item.Length -gt 536870912) {
        throw "$Role must be a non-empty bounded regular file."
    }
    return [IO.Path]::GetFullPath($item.FullName)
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

function Get-ProcessEnvironment([string]$Name) {
    return [Environment]::GetEnvironmentVariable($Name, 'Process')
}

function Set-ProcessEnvironment([string]$Name, [AllowNull()][string]$Value) {
    [Environment]::SetEnvironmentVariable($Name, $Value, 'Process')
}

function Get-BytesFromLowerHex([string]$Value, [int]$Length, [string]$Label) {
    if ($Value -cnotmatch "^[0-9a-f]{$($Length * 2)}$") { throw "$Label must be lowercase hexadecimal." }
    $bytes = [byte[]]::new($Length)
    for ($index = 0; $index -lt $Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($Value.Substring($index * 2, 2), 16)
    }
    return ,$bytes
}

function Get-LowerHex([byte[]]$Bytes) {
    return [Convert]::ToHexString($Bytes).ToLowerInvariant()
}

function Assert-LicensePublicKeyring([string]$Text, [string]$ApprovedHex, [string]$ApprovedFingerprint,
    [string]$ArtifactSigner) {
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text.Length -gt 65536 -or
        $Text.Contains([char]0)) {
        throw 'Buyer license public keyring is missing or exceeds its bound.'
    }
    $lines = @([regex]::Split($Text, "`r?`n"))
    while ($lines.Count -gt 0 -and $lines[-1] -ceq '') { $lines = @($lines[0..($lines.Count - 2)]) }
    if ($lines.Count -lt 4 -or $lines[0].Trim() -cne 'HEAT3-PUBLIC-KEYRING-V2' -or
        $lines[1] -cnotmatch '^product_id=(0|[1-9][0-9]{0,38})$' -or
        $lines[-1] -cnotmatch '^fingerprint=sha256:([0-9a-f]{64})$') {
        throw 'Buyer license public keyring does not match the canonical v2 text format.'
    }
    $decimalId = [Numerics.BigInteger]::Parse($lines[1].Substring('product_id='.Length),
        [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture)
    $hexId = [Numerics.BigInteger]::Parse(('0' + $ApprovedHex),
        [Globalization.NumberStyles]::AllowHexSpecifier, [Globalization.CultureInfo]::InvariantCulture)
    if ($hexId.IsZero -or $decimalId -ne $hexId) {
        throw 'Buyer license keyring Product ID differs from the independently pinned Product ID.'
    }
    $productBytes = $hexId.ToByteArray($true, $true)
    if ($productBytes.Length -gt 16) { throw 'Buyer license Product ID exceeds 128 bits.' }
    $fixedProductBytes = [byte[]]::new(16)
    [Array]::Copy($productBytes, 0, $fixedProductBytes, 16 - $productBytes.Length, $productBytes.Length)

    $entries = [Collections.Generic.List[object]]::new()
    $seenIds = [Collections.Generic.HashSet[int]]::new()
    $seenKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $declaredFingerprint = 'sha256:' + $lines[-1].Substring('fingerprint=sha256:'.Length)
    for ($index = 2; $index -lt $lines.Count - 1; $index++) {
        if ($lines[$index] -cnotmatch '^key=([0-9]{1,3}):([0-9a-f]{64})$') {
            throw 'Buyer license public keyring contains a malformed or unexpected line.'
        }
        $keyId = [int]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
        $keyHex = $Matches[2]
        if ($keyId -lt 1 -or $keyId -gt 255 -or -not $seenIds.Add($keyId) -or -not $seenKeys.Add($keyHex) -or
            $keyHex -ceq '0' * 64 -or
            $keyHex -ceq '2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed3009760e069881db102') {
            throw 'Buyer license public keyring contains a reserved, duplicate, zero, or fixture key.'
        }
        $entries.Add([pscustomobject]@{ Id = $keyId; Hex = $keyHex })
    }
    if ($entries.Count -lt 1 -or $entries.Count -gt 255) {
        throw 'Buyer license public keyring must contain one through 255 keys.'
    }
    $sorted = @($entries | Sort-Object Id)
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $domain = [Text.Encoding]::ASCII.GetBytes("heat-toolkit/public-keyring/v2`0")
        $hash.AppendData($domain)
        $hash.AppendData($fixedProductBytes)
        foreach ($entry in $sorted) {
            $hash.AppendData([byte[]]@([byte]$entry.Id))
            $hash.AppendData((Get-BytesFromLowerHex $entry.Hex 32 'License public key'))
        }
        $calculatedFingerprint = 'sha256:' + (Get-LowerHex $hash.GetHashAndReset())
    } finally { $hash.Dispose() }
    if ($calculatedFingerprint -cne $declaredFingerprint -or $calculatedFingerprint -cne $ApprovedFingerprint) {
        throw "Buyer license public keyring fingerprint mismatch (calculated $calculatedFingerprint; declared $declaredFingerprint; approved $ApprovedFingerprint)."
    }

    # Validate Ed25519 encodings through the coordinator's pinned crypto implementation.
    for ($offset = 0; $offset -lt $sorted.Count; $offset += 8) {
        $group = @($sorted | Select-Object -Skip $offset -First 8)
        $spec = @()
        for ($entryIndex = 0; $entryIndex -lt $group.Count; $entryIndex++) {
            $spec += "$($entryIndex + 1):$($group[$entryIndex].Hex)"
        }
        $canonicalSpec = $spec -join ';'
        $canonicalBytes = [Text.Encoding]::UTF8.GetBytes("HEAT Toolkit/executable publisher keys/v1`0$canonicalSpec")
        $publicFingerprint = Get-LowerHex ([Security.Cryptography.SHA256]::HashData($canonicalBytes))
        & $ArtifactSigner public-info --public-keys $canonicalSpec --fingerprint $publicFingerprint | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Buyer license keyring contains an invalid or weak Ed25519 key.' }
    }
}

function Assert-ArtifactPublicKeys([string]$PublicKeys, [string]$Fingerprint, [string]$Role, [string]$Signer) {
    & $Signer public-info --public-keys $PublicKeys --fingerprint $Fingerprint | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$Role artifact signing public keys do not match their approved fingerprint." }
}

function Invoke-ArtifactSign([string]$Action, [string]$Application, [string]$Binary,
    [string]$Version, [string]$PublicKeys, [string]$Fingerprint, [string]$KeyId,
    [string]$ProductId, [string]$Signer) {
    $arguments = @($Action, '--binary', $Binary, '--application', $Application, '--version', $Version,
        '--public-keys', $PublicKeys, '--fingerprint', $Fingerprint)
    if ($Application -ceq 'buyer') { $arguments += @('--product-id', $ProductId) }
    if ($Action -ceq 'sign') {
        $seedName = if ($Application -ceq 'buyer') { 'HEAT3_ARTIFACT_SIGNING_SEED' } else { 'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED' }
        $arguments += @('--key-id', $KeyId, '--signing-seed-env', $seedName)
    }
    & $Signer @arguments
    if ($LASTEXITCODE -ne 0) { throw "$Application executable integrity $Action failed." }
}

function Invoke-PinnedAuthenticode([string]$Application, [string]$Action, [string[]]$Files,
    [string]$Signer, [hashtable]$Material) {
    $prefix = if ($Application -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
    Set-ProcessEnvironment "${prefix}_SELF_SIGNED" '1'
    Set-ProcessEnvironment "${prefix}_CERT_SHA256" $Material.Pin
    if ($Action -ceq 'Sign') {
        Set-ProcessEnvironment "${prefix}_CERT_BASE64" $Material.PfxBase64
        Set-ProcessEnvironment "${prefix}_CERT_PASSWORD" $Material.Password
    }
    & $Signer -Application $Application -Action $Action -Files $Files | Out-Null
}

function Copy-ZipEntry([IO.Compression.ZipArchiveEntry]$Entry, [string]$Destination) {
    if ($Entry.Length -le 0 -or $Entry.Length -gt 536870912) {
        throw 'Signed buyer/seller ZIP entry exceeds its supported size.'
    }
    $input = $Entry.Open()
    try {
        $output = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $input.CopyTo($output)
            $output.Flush($true)
        } finally { $output.Dispose() }
    } finally { $input.Dispose() }
    if ((Get-Item -LiteralPath $Destination).Length -ne $Entry.Length) {
        throw 'Signed ZIP entry length changed during extraction.'
    }
}

function Assert-ZipPayload([string]$ZipPath, [string]$Application, [string]$ExecutableName,
    [string]$PublicKeys, [string]$Fingerprint, [string]$Version, [string]$ProductId,
    [string]$ArtifactSigner, [string]$AuthenticodeSigner, [string]$TempRoot,
    [hashtable]$AuthenticodeMaterial) {
    $zip = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $expectedExe = $ExecutableName
        $expectedSidecar = "$ExecutableName.integrity"
        $entries = @($zip.Entries)
        $actualNames = @($entries | ForEach-Object FullName | Sort-Object -CaseSensitive)
        $expectedNames = @($expectedExe, $expectedSidecar) | Sort-Object -CaseSensitive
        if ($actualNames.Count -ne 2 -or
            @(Compare-Object -ReferenceObject $expectedNames -DifferenceObject $actualNames -CaseSensitive).Count -gt 0) {
            throw "$Application ZIP contains an unexpected payload or crossed product profile."
        }
        $directory = Join-Path $TempRoot ("verify-zip-" + $Application)
        New-Item -ItemType Directory -Path $directory | Out-Null
        $exePath = Join-Path $directory $expectedExe
        $sidecarPath = "$exePath.integrity"
        Copy-ZipEntry @($entries | Where-Object FullName -CEQ $expectedExe)[0] $exePath
        Copy-ZipEntry @($entries | Where-Object FullName -CEQ $expectedSidecar)[0] $sidecarPath
        Invoke-PinnedAuthenticode $Application Verify @($exePath) $AuthenticodeSigner $AuthenticodeMaterial
        Invoke-ArtifactSign verify $Application $exePath $Version $PublicKeys $Fingerprint '0' $ProductId $ArtifactSigner
    } finally { $zip.Dispose() }
}

function Write-Provenance([string]$Directory, [string]$Application, [string]$Version,
    [string]$SourceSha, [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$ProductId, [string]$LicenseFingerprint, [string]$ArtifactFingerprint,
    [string]$UpdateFingerprint, [string]$UpdateKeyId, [bool]$IsFixture) {
    $prefix = if ($Application -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $files = @(Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name)
    $expectedNames = @("$prefix-$Version.msi", "$prefix-$Version-$ArchiveDate.zip")
    if ($Application -ceq 'buyer') { $expectedNames += 'update-manifest-v1.json' }
    if ($files.Count -ne $expectedNames.Count -or
        @(Compare-Object -ReferenceObject ($expectedNames | Sort-Object) -DifferenceObject @($files.Name | Sort-Object) -CaseSensitive).Count -gt 0) {
        throw "$Application staging does not match its exact package allowlist before provenance."
    }
    $records = foreach ($file in $files) {
        $status = if ($file.Extension -ceq '.msi') { 'PinnedSelfSigned' }
            elseif ($file.Extension -ceq '.zip') { 'ContainedSignedExecutable' }
            else { 'Ed25519SignedUpdateManifest' }
        [ordered]@{
            name = $file.Name
            sha256 = Get-FileSha256 $file.FullName
            size_bytes = $file.Length
            authenticode = $status
        }
    }
    $isBuyer = $Application -ceq 'buyer'
    $provenance = [ordered]@{
        schema_version = 7
        source_repository = 'Snidget-lab/heat-toolkit'
        source_commit = $SourceSha
        source_ref = 'refs/heads/main'
        source_run_id = $SourceRunId
        source_run_attempt = $SourceRunAttempt
        source_artifact_id = $SourceArtifactId
        source_artifact_digest = $SourceArtifactDigest
        coordinator_repository = 'Snidget-lab/releases'
        coordinator_commit = $CoordinatorSha
        candidate_index_sha256 = $CandidateIndexSha256
        source_commit_kind = 'verified_source_candidate_artifact'
        fixture_only = $IsFixture
        package_version = $Version
        application = $Application
        product_profile = $Application
        product_id = if ($isBuyer) { $ProductId } else { $null }
        target = 'x86_64-pc-windows-msvc'
        offline_public_keyring_fingerprint = if ($isBuyer) { $LicenseFingerprint } else { $null }
        artifact_public_keys_fingerprint = $ArtifactFingerprint
        update_manifest = if ($isBuyer) { 'update-manifest-v1.json' } else { $null }
        update_manifest_key_id = if ($isBuyer) { $UpdateKeyId } else { $null }
        update_manifest_keyring_fingerprint = if ($isBuyer) { $UpdateFingerprint } else { $null }
        artifacts = @($records)
    }
    $destination = Join-Path $Directory 'release-provenance.json'
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($provenance | ConvertTo-Json -Depth 10) + "`n")
    $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }

    $checksumInputs = @(Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name)
    $lines = @($checksumInputs | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
    $checksumBytes = [Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`n") + "`n")
    $checksumPath = Join-Path $Directory 'SHA256SUMS'
    $checksumStream = [IO.File]::Open($checksumPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $checksumStream.Write($checksumBytes, 0, $checksumBytes.Length); $checksumStream.Flush($true) }
    finally { $checksumStream.Dispose(); [Array]::Clear($checksumBytes, 0, $checksumBytes.Length) }
}

function Assert-Checksums([string]$Directory) {
    $sumFile = Join-Path $Directory 'SHA256SUMS'
    $actual = @(Get-Content -LiteralPath $sumFile)
    $inputs = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object Name -CNE 'SHA256SUMS' | Sort-Object Name)
    $expected = @($inputs | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
    if ($actual.Count -ne $expected.Count -or ($actual -join "`n") -cne ($expected -join "`n")) {
        throw 'Package staging checksums do not match the exact buyer/seller files.'
    }
}

$artifactSigner = Resolve-RegularFile $ArtifactSignerPath 'Coordinator artifact signer'
$updateSigner = Resolve-RegularFile $UpdateManifestSignerPath 'Coordinator update-manifest signer'
$candidateValidator = Resolve-RegularFile $CandidateValidatorPath 'Candidate validator'
$authenticodeSigner = Resolve-RegularFile $AuthenticodeSignerPath 'Coordinator Authenticode signer'
$packageBuilder = Resolve-RegularFile $PackageBuilderPath 'Coordinator package builder'
Assert-ArtifactPublicKeys $BuyerArtifactPublicKeys $BuyerArtifactKeyFingerprint 'Buyer' $artifactSigner
Assert-ArtifactPublicKeys $SellerArtifactPublicKeys $SellerArtifactKeyFingerprint 'Seller' $artifactSigner
Assert-LicensePublicKeyring $LicensePublicKeyring $ExpectedProductId $LicenseKeyringFingerprint $artifactSigner

$licenseKeyring = [regex]::Split($LicensePublicKeyring, "`r?`n")
$updateKeyEntries = @($UpdatePublicKeyring.Split(';') | Where-Object { $_ -ne '' })
if ($updateKeyEntries.Count -lt 1 -or $UpdatePublicKeyring.Length -gt 4096) {
    throw 'Buyer update public keyring is missing or exceeds its supported bound.'
}
$updateSeed = Get-ProcessEnvironment 'HEAT3_UPDATE_SIGNING_SEED'
$buyerArtifactSeed = Get-ProcessEnvironment 'HEAT3_ARTIFACT_SIGNING_SEED'
$sellerArtifactSeed = Get-ProcessEnvironment 'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED'
foreach ($seed in @($updateSeed, $buyerArtifactSeed, $sellerArtifactSeed)) {
    if ($seed -cnotmatch '^[0-9a-f]{64}$') { throw 'A required coordinator signing seed is missing or malformed.' }
}
$authMaterial = @{}
foreach ($app in @('buyer', 'seller')) {
    $prefix = if ($app -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
    $selfSigned = Get-ProcessEnvironment "${prefix}_SELF_SIGNED"
    $pin = Get-ProcessEnvironment "${prefix}_CERT_SHA256"
    $pfx = Get-ProcessEnvironment "${prefix}_CERT_BASE64"
    $password = Get-ProcessEnvironment "${prefix}_CERT_PASSWORD"
    if ($selfSigned -cne '1' -or $pin -cnotmatch '^[0-9a-f]{64}$' -or
        [string]::IsNullOrWhiteSpace($pfx) -or [string]::IsNullOrWhiteSpace($password)) {
        throw "$app requires its independently pinned self-signed Authenticode certificate and protected PFX inputs."
    }
    $authMaterial[$app] = @{ Pin = $pin; PfxBase64 = $pfx; Password = $password }
}

$candidatePath = [IO.Path]::GetFullPath($CandidateDirectory)
$outputPath = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd([char[]]@([char]92, [char]47))
if ((Test-PathContains $candidatePath $outputPath) -or (Test-PathContains $outputPath $candidatePath)) {
    throw 'Candidate and package output directories must be separate, non-overlapping paths.'
}
$candidateArguments = @{
    CandidateDirectory = $candidatePath
    SourceSha = $SourceSha
    SourceRunId = $SourceRunId
    SourceRunAttempt = $SourceRunAttempt
    ArtifactId = $SourceArtifactId
    ExpectedProductId = $ExpectedProductId
}
if ($FixtureOnly) { $candidateArguments.AllowFixtureOnly = $true }
$candidate = & $candidateValidator @candidateArguments
if ($candidate.CandidateIndexSha256 -cne $ExpectedCandidateIndexSha256 -or
    $candidate.ProductId -cne $ExpectedProductId) {
    throw 'Downloaded candidate index or Product ID differs from the post-approval preflight output.'
}

$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([char[]]@([char]92, [char]47)) + [IO.Path]::DirectorySeparatorChar
$tempPrefix = 'heat3-private-composer-build-'
$workRoot = [IO.Path]::GetFullPath((Join-Path $tempRoot ($tempPrefix + [guid]::NewGuid().ToString('N'))))
if (-not $workRoot.StartsWith($tempRoot + $tempPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $workRoot)) {
    throw 'Could not allocate an owned private package-composition directory.'
}

$outputCreated = $false
try {
    New-Item -ItemType Directory -Path $workRoot | Out-Null
    if (Test-Path -LiteralPath $outputPath) {
        $outputItem = Get-Item -LiteralPath $outputPath -Force
        if (-not $outputItem.PSIsContainer -or ($outputItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            @(Get-ChildItem -LiteralPath $outputPath -Force).Count -ne 0) {
            throw 'Package output must be a new empty directory so stale products cannot be reused.'
        }
    } else {
        New-Item -ItemType Directory -Path $outputPath | Out-Null
        $outputCreated = $true
    }
    $buyerOutput = Join-Path $outputPath 'buyer'
    $sellerOutput = Join-Path $outputPath 'seller'
    New-Item -ItemType Directory -Path $buyerOutput,$sellerOutput | Out-Null

    $buyerWork = Join-Path $workRoot 'buyer'
    $sellerWork = Join-Path $workRoot 'seller'
    New-Item -ItemType Directory -Path $buyerWork,$sellerWork | Out-Null
    $buyerExe = Join-Path $buyerWork 'heat3_povorotnik.exe'
    $buyerHelper = Join-Path $buyerWork 'heat-update-helper.exe'
    $sellerExe = Join-Path $sellerWork 'heat-license-manager.exe'
    Copy-Item -LiteralPath (Join-Path $candidatePath 'buyer\heat3_povorotnik.exe') -Destination $buyerExe
    Copy-Item -LiteralPath (Join-Path $candidatePath 'buyer\heat-update-helper.exe') -Destination $buyerHelper
    Copy-Item -LiteralPath (Join-Path $candidatePath 'seller\heat-license-manager.exe') -Destination $sellerExe

    Invoke-PinnedAuthenticode buyer Sign @($buyerExe, $buyerHelper) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Sign @($sellerExe) $authenticodeSigner $authMaterial.seller
    Invoke-PinnedAuthenticode buyer Verify @($buyerExe, $buyerHelper) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Verify @($sellerExe) $authenticodeSigner $authMaterial.seller

    $buyerIntegrity = "$buyerExe.integrity"
    $sellerIntegrity = "$sellerExe.integrity"
    foreach ($binary in @(
        [pscustomobject]@{ Application = 'buyer'; Path = $buyerExe; Version = $candidate.BuyerVersion; Keys = $BuyerArtifactPublicKeys; Fingerprint = $BuyerArtifactKeyFingerprint; KeyId = $BuyerArtifactKeyId; Product = $ExpectedProductId },
        [pscustomobject]@{ Application = 'buyer'; Path = $buyerHelper; Version = $candidate.BuyerVersion; Keys = $BuyerArtifactPublicKeys; Fingerprint = $BuyerArtifactKeyFingerprint; KeyId = $BuyerArtifactKeyId; Product = $ExpectedProductId },
        [pscustomobject]@{ Application = 'seller'; Path = $sellerExe; Version = $candidate.SellerVersion; Keys = $SellerArtifactPublicKeys; Fingerprint = $SellerArtifactKeyFingerprint; KeyId = $SellerArtifactKeyId; Product = '' }
    )) {
        Invoke-ArtifactSign sign $binary.Application $binary.Path $binary.Version $binary.Keys `
            $binary.Fingerprint $binary.KeyId $binary.Product $artifactSigner
        Invoke-ArtifactSign verify $binary.Application $binary.Path $binary.Version $binary.Keys `
            $binary.Fingerprint $binary.KeyId $binary.Product $artifactSigner
    }

    & $packageBuilder -BuyerExecutable $buyerExe -BuyerIntegrity $buyerIntegrity `
        -BuyerUpdateHelper $buyerHelper -SellerExecutable $sellerExe -SellerIntegrity $sellerIntegrity `
        -BuyerOutputDirectory $buyerOutput -SellerOutputDirectory $sellerOutput `
        -BuyerVersion $candidate.BuyerVersion -SellerVersion $candidate.SellerVersion `
        -ArchiveDate $ArchiveDate -WixRoot $WixRoot | Out-Null

    $buyerMsi = Join-Path $buyerOutput "heat3_povorotnik-$($candidate.BuyerVersion).msi"
    $buyerZip = Join-Path $buyerOutput "heat3_povorotnik-$($candidate.BuyerVersion)-$ArchiveDate.zip"
    $sellerMsi = Join-Path $sellerOutput "heat-license-manager-$($candidate.SellerVersion).msi"
    $sellerZip = Join-Path $sellerOutput "heat-license-manager-$($candidate.SellerVersion)-$ArchiveDate.zip"

    Invoke-PinnedAuthenticode buyer Sign @($buyerMsi) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Sign @($sellerMsi) $authenticodeSigner $authMaterial.seller
    Invoke-PinnedAuthenticode buyer Verify @($buyerMsi) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Verify @($sellerMsi) $authenticodeSigner $authMaterial.seller

    $manifestPath = Join-Path $buyerOutput 'update-manifest-v1.json'
    & $updateSigner sign --msi $buyerMsi --manifest $manifestPath --product-id $ExpectedProductId `
        --version $candidate.BuyerVersion --keyring $UpdatePublicKeyring `
        --keyring-fingerprint $UpdateKeyringFingerprint --primary-key-id $UpdatePrimaryKeyId `
        --allowed-url-rules $allowedUrlRules `
        --signing-seed-env 'HEAT3_UPDATE_SIGNING_SEED'
    if ($LASTEXITCODE -ne 0) { throw 'Buyer update manifest signing failed.' }
    & $updateSigner verify --msi $buyerMsi --manifest $manifestPath --product-id $ExpectedProductId `
        --version $candidate.BuyerVersion --keyring $UpdatePublicKeyring `
        --keyring-fingerprint $UpdateKeyringFingerprint --primary-key-id $UpdatePrimaryKeyId `
        --allowed-url-rules $allowedUrlRules
    if ($LASTEXITCODE -ne 0) { throw 'Buyer update manifest verification failed.' }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    Assert-ZipPayload $buyerZip 'buyer' 'heat3_povorotnik.exe' $BuyerArtifactPublicKeys `
        $BuyerArtifactKeyFingerprint $candidate.BuyerVersion $ExpectedProductId $artifactSigner `
        $authenticodeSigner $workRoot $authMaterial.buyer
    Assert-ZipPayload $sellerZip 'seller' 'heat-license-manager.exe' $SellerArtifactPublicKeys `
        $SellerArtifactKeyFingerprint $candidate.SellerVersion '' $artifactSigner `
        $authenticodeSigner $workRoot $authMaterial.seller

    Write-Provenance $buyerOutput 'buyer' $candidate.BuyerVersion $SourceSha $SourceRunId `
        $SourceRunAttempt $SourceArtifactId $SourceArtifactDigest $CoordinatorSha `
        $candidate.CandidateIndexSha256 $ExpectedProductId $LicenseKeyringFingerprint `
        $BuyerArtifactKeyFingerprint $UpdateKeyringFingerprint $UpdatePrimaryKeyId ([bool]$FixtureOnly)
    Write-Provenance $sellerOutput 'seller' $candidate.SellerVersion $SourceSha $SourceRunId `
        $SourceRunAttempt $SourceArtifactId $SourceArtifactDigest $CoordinatorSha `
        $candidate.CandidateIndexSha256 $ExpectedProductId $LicenseKeyringFingerprint `
        $SellerArtifactKeyFingerprint $UpdateKeyringFingerprint $UpdatePrimaryKeyId ([bool]$FixtureOnly)
    Assert-Checksums $buyerOutput
    Assert-Checksums $sellerOutput

    if ($FixtureOnly) {
        Write-Output 'PASS: synthetic buyer/seller packages, pinned EXE/MSI signatures, integrity sidecars, update manifest, provenance, and checksums were composed. Fixture provenance is marked non-publishable.'
    } else {
        Write-Output "PASS: verified source candidate composed into isolated buyer/seller staging for versions $($candidate.BuyerVersion) and $($candidate.SellerVersion). No network or publication action was performed."
    }
} finally {
    foreach ($name in @(
        'HEAT3_ARTIFACT_SIGNING_SEED','HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED','HEAT3_UPDATE_SIGNING_SEED',
        'HEAT3_CODESIGN_CERT_BASE64','HEAT3_CODESIGN_CERT_PASSWORD',
        'HEAT_LICENSE_MANAGER_CODESIGN_CERT_BASE64','HEAT_LICENSE_MANAGER_CODESIGN_CERT_PASSWORD'
    )) { Set-ProcessEnvironment $name $null }
    foreach ($material in $authMaterial.Values) { $material.PfxBase64 = $null; $material.Password = $null }
    if (Test-Path -LiteralPath $workRoot) {
        $resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $workRoot).Path)
        if (-not $resolved.StartsWith($tempRoot + $tempPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a package-composition directory outside its owned temp prefix.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($outputCreated -and (Test-Path -LiteralPath $outputPath) -and
        @(Get-ChildItem -LiteralPath $outputPath -Force).Count -eq 0) {
        Remove-Item -LiteralPath $outputPath -Force -ErrorAction SilentlyContinue
    }
}
 -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Buyer update manifest destination must be the separately configured buyer-only repository and canonical release URL.'
}
$allowedUrlRules = "github.com|/$BuyerRepository/releases/"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'HEAT3 candidate composition requires Windows.'
}
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$' -or
    $SourceRunId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceRunAttempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
    $SourceArtifactId -cnotmatch '^[1-9][0-9]{0,18}$' -or
    $SourceArtifactDigest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $ExpectedCandidateIndexSha256 -cnotmatch '^[0-9a-f]{64}$' -or
    $CoordinatorSha -cnotmatch '^[0-9a-f]{40}$' -or
    $ExpectedProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$' -or
    $ArchiveDate -cnotmatch '^[0-9]{8}$') {
    throw 'Candidate, coordinator, product, or archive identity values are not canonical.'
}
if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $BuyerArtifactKeyId -cnotmatch '^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$' -or
    $SellerArtifactKeyId -cnotmatch '^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$' -or
    $UpdatePrimaryKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
    throw 'Approved public-key fingerprints or key IDs are not canonical.'
}

function Resolve-RegularFile([string]$Path, [string]$Role) {
    if (-not [IO.Path]::IsPathRooted($Path)) { throw "$Role path must be absolute." }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -le 0 -or $item.Length -gt 536870912) {
        throw "$Role must be a non-empty bounded regular file."
    }
    return [IO.Path]::GetFullPath($item.FullName)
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

function Get-ProcessEnvironment([string]$Name) {
    return [Environment]::GetEnvironmentVariable($Name, 'Process')
}

function Set-ProcessEnvironment([string]$Name, [AllowNull()][string]$Value) {
    [Environment]::SetEnvironmentVariable($Name, $Value, 'Process')
}

function Get-BytesFromLowerHex([string]$Value, [int]$Length, [string]$Label) {
    if ($Value -cnotmatch "^[0-9a-f]{$($Length * 2)}$") { throw "$Label must be lowercase hexadecimal." }
    $bytes = [byte[]]::new($Length)
    for ($index = 0; $index -lt $Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($Value.Substring($index * 2, 2), 16)
    }
    return ,$bytes
}

function Get-LowerHex([byte[]]$Bytes) {
    return [Convert]::ToHexString($Bytes).ToLowerInvariant()
}

function Assert-LicensePublicKeyring([string]$Text, [string]$ApprovedHex, [string]$ApprovedFingerprint,
    [string]$ArtifactSigner) {
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text.Length -gt 65536 -or
        $Text.Contains([char]0)) {
        throw 'Buyer license public keyring is missing or exceeds its bound.'
    }
    $lines = @([regex]::Split($Text, "`r?`n"))
    while ($lines.Count -gt 0 -and $lines[-1] -ceq '') { $lines = @($lines[0..($lines.Count - 2)]) }
    if ($lines.Count -lt 4 -or $lines[0].Trim() -cne 'HEAT3-PUBLIC-KEYRING-V2' -or
        $lines[1] -cnotmatch '^product_id=(0|[1-9][0-9]{0,38})$' -or
        $lines[-1] -cnotmatch '^fingerprint=sha256:([0-9a-f]{64})$') {
        throw 'Buyer license public keyring does not match the canonical v2 text format.'
    }
    $decimalId = [Numerics.BigInteger]::Parse($lines[1].Substring('product_id='.Length),
        [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture)
    $hexId = [Numerics.BigInteger]::Parse(('0' + $ApprovedHex),
        [Globalization.NumberStyles]::AllowHexSpecifier, [Globalization.CultureInfo]::InvariantCulture)
    if ($hexId.IsZero -or $decimalId -ne $hexId) {
        throw 'Buyer license keyring Product ID differs from the independently pinned Product ID.'
    }
    $productBytes = $hexId.ToByteArray($true, $true)
    if ($productBytes.Length -gt 16) { throw 'Buyer license Product ID exceeds 128 bits.' }
    $fixedProductBytes = [byte[]]::new(16)
    [Array]::Copy($productBytes, 0, $fixedProductBytes, 16 - $productBytes.Length, $productBytes.Length)

    $entries = [Collections.Generic.List[object]]::new()
    $seenIds = [Collections.Generic.HashSet[int]]::new()
    $seenKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $declaredFingerprint = 'sha256:' + $lines[-1].Substring('fingerprint=sha256:'.Length)
    for ($index = 2; $index -lt $lines.Count - 1; $index++) {
        if ($lines[$index] -cnotmatch '^key=([0-9]{1,3}):([0-9a-f]{64})$') {
            throw 'Buyer license public keyring contains a malformed or unexpected line.'
        }
        $keyId = [int]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
        $keyHex = $Matches[2]
        if ($keyId -lt 1 -or $keyId -gt 255 -or -not $seenIds.Add($keyId) -or -not $seenKeys.Add($keyHex) -or
            $keyHex -ceq '0' * 64 -or
            $keyHex -ceq '2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed3009760e069881db102') {
            throw 'Buyer license public keyring contains a reserved, duplicate, zero, or fixture key.'
        }
        $entries.Add([pscustomobject]@{ Id = $keyId; Hex = $keyHex })
    }
    if ($entries.Count -lt 1 -or $entries.Count -gt 255) {
        throw 'Buyer license public keyring must contain one through 255 keys.'
    }
    $sorted = @($entries | Sort-Object Id)
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $domain = [Text.Encoding]::ASCII.GetBytes("heat-toolkit/public-keyring/v2`0")
        $hash.AppendData($domain)
        $hash.AppendData($fixedProductBytes)
        foreach ($entry in $sorted) {
            $hash.AppendData([byte[]]@([byte]$entry.Id))
            $hash.AppendData((Get-BytesFromLowerHex $entry.Hex 32 'License public key'))
        }
        $calculatedFingerprint = 'sha256:' + (Get-LowerHex $hash.GetHashAndReset())
    } finally { $hash.Dispose() }
    if ($calculatedFingerprint -cne $declaredFingerprint -or $calculatedFingerprint -cne $ApprovedFingerprint) {
        throw "Buyer license public keyring fingerprint mismatch (calculated $calculatedFingerprint; declared $declaredFingerprint; approved $ApprovedFingerprint)."
    }

    # Validate Ed25519 encodings through the coordinator's pinned crypto implementation.
    for ($offset = 0; $offset -lt $sorted.Count; $offset += 8) {
        $group = @($sorted | Select-Object -Skip $offset -First 8)
        $spec = @()
        for ($entryIndex = 0; $entryIndex -lt $group.Count; $entryIndex++) {
            $spec += "$($entryIndex + 1):$($group[$entryIndex].Hex)"
        }
        $canonicalSpec = $spec -join ';'
        $canonicalBytes = [Text.Encoding]::UTF8.GetBytes("HEAT Toolkit/executable publisher keys/v1`0$canonicalSpec")
        $publicFingerprint = Get-LowerHex ([Security.Cryptography.SHA256]::HashData($canonicalBytes))
        & $ArtifactSigner public-info --public-keys $canonicalSpec --fingerprint $publicFingerprint | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Buyer license keyring contains an invalid or weak Ed25519 key.' }
    }
}

function Assert-ArtifactPublicKeys([string]$PublicKeys, [string]$Fingerprint, [string]$Role, [string]$Signer) {
    & $Signer public-info --public-keys $PublicKeys --fingerprint $Fingerprint | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$Role artifact signing public keys do not match their approved fingerprint." }
}

function Invoke-ArtifactSign([string]$Action, [string]$Application, [string]$Binary,
    [string]$Version, [string]$PublicKeys, [string]$Fingerprint, [string]$KeyId,
    [string]$ProductId, [string]$Signer) {
    $arguments = @($Action, '--binary', $Binary, '--application', $Application, '--version', $Version,
        '--public-keys', $PublicKeys, '--fingerprint', $Fingerprint)
    if ($Application -ceq 'buyer') { $arguments += @('--product-id', $ProductId) }
    if ($Action -ceq 'sign') {
        $seedName = if ($Application -ceq 'buyer') { 'HEAT3_ARTIFACT_SIGNING_SEED' } else { 'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED' }
        $arguments += @('--key-id', $KeyId, '--signing-seed-env', $seedName)
    }
    & $Signer @arguments
    if ($LASTEXITCODE -ne 0) { throw "$Application executable integrity $Action failed." }
}

function Invoke-PinnedAuthenticode([string]$Application, [string]$Action, [string[]]$Files,
    [string]$Signer, [hashtable]$Material) {
    $prefix = if ($Application -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
    Set-ProcessEnvironment "${prefix}_SELF_SIGNED" '1'
    Set-ProcessEnvironment "${prefix}_CERT_SHA256" $Material.Pin
    if ($Action -ceq 'Sign') {
        Set-ProcessEnvironment "${prefix}_CERT_BASE64" $Material.PfxBase64
        Set-ProcessEnvironment "${prefix}_CERT_PASSWORD" $Material.Password
    }
    & $Signer -Application $Application -Action $Action -Files $Files | Out-Null
}

function Copy-ZipEntry([IO.Compression.ZipArchiveEntry]$Entry, [string]$Destination) {
    if ($Entry.Length -le 0 -or $Entry.Length -gt 536870912) {
        throw 'Signed buyer/seller ZIP entry exceeds its supported size.'
    }
    $input = $Entry.Open()
    try {
        $output = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $input.CopyTo($output)
            $output.Flush($true)
        } finally { $output.Dispose() }
    } finally { $input.Dispose() }
    if ((Get-Item -LiteralPath $Destination).Length -ne $Entry.Length) {
        throw 'Signed ZIP entry length changed during extraction.'
    }
}

function Assert-ZipPayload([string]$ZipPath, [string]$Application, [string]$ExecutableName,
    [string]$PublicKeys, [string]$Fingerprint, [string]$Version, [string]$ProductId,
    [string]$ArtifactSigner, [string]$AuthenticodeSigner, [string]$TempRoot,
    [hashtable]$AuthenticodeMaterial) {
    $zip = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $expectedExe = $ExecutableName
        $expectedSidecar = "$ExecutableName.integrity"
        $entries = @($zip.Entries)
        $actualNames = @($entries | ForEach-Object FullName | Sort-Object -CaseSensitive)
        $expectedNames = @($expectedExe, $expectedSidecar) | Sort-Object -CaseSensitive
        if ($actualNames.Count -ne 2 -or
            @(Compare-Object -ReferenceObject $expectedNames -DifferenceObject $actualNames -CaseSensitive).Count -gt 0) {
            throw "$Application ZIP contains an unexpected payload or crossed product profile."
        }
        $directory = Join-Path $TempRoot ("verify-zip-" + $Application)
        New-Item -ItemType Directory -Path $directory | Out-Null
        $exePath = Join-Path $directory $expectedExe
        $sidecarPath = "$exePath.integrity"
        Copy-ZipEntry @($entries | Where-Object FullName -CEQ $expectedExe)[0] $exePath
        Copy-ZipEntry @($entries | Where-Object FullName -CEQ $expectedSidecar)[0] $sidecarPath
        Invoke-PinnedAuthenticode $Application Verify @($exePath) $AuthenticodeSigner $AuthenticodeMaterial
        Invoke-ArtifactSign verify $Application $exePath $Version $PublicKeys $Fingerprint '0' $ProductId $ArtifactSigner
    } finally { $zip.Dispose() }
}

function Write-Provenance([string]$Directory, [string]$Application, [string]$Version,
    [string]$SourceSha, [string]$SourceRunId, [string]$SourceRunAttempt, [string]$SourceArtifactId,
    [string]$SourceArtifactDigest, [string]$CoordinatorSha, [string]$CandidateIndexSha256,
    [string]$ProductId, [string]$LicenseFingerprint, [string]$ArtifactFingerprint,
    [string]$UpdateFingerprint, [string]$UpdateKeyId, [bool]$IsFixture) {
    $prefix = if ($Application -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $files = @(Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name)
    $expectedNames = @("$prefix-$Version.msi", "$prefix-$Version-$ArchiveDate.zip")
    if ($Application -ceq 'buyer') { $expectedNames += 'update-manifest-v1.json' }
    if ($files.Count -ne $expectedNames.Count -or
        @(Compare-Object -ReferenceObject ($expectedNames | Sort-Object) -DifferenceObject @($files.Name | Sort-Object) -CaseSensitive).Count -gt 0) {
        throw "$Application staging does not match its exact package allowlist before provenance."
    }
    $records = foreach ($file in $files) {
        $status = if ($file.Extension -ceq '.msi') { 'PinnedSelfSigned' }
            elseif ($file.Extension -ceq '.zip') { 'ContainedSignedExecutable' }
            else { 'Ed25519SignedUpdateManifest' }
        [ordered]@{
            name = $file.Name
            sha256 = Get-FileSha256 $file.FullName
            size_bytes = $file.Length
            authenticode = $status
        }
    }
    $isBuyer = $Application -ceq 'buyer'
    $provenance = [ordered]@{
        schema_version = 7
        source_repository = 'Snidget-lab/heat-toolkit'
        source_commit = $SourceSha
        source_ref = 'refs/heads/main'
        source_run_id = $SourceRunId
        source_run_attempt = $SourceRunAttempt
        source_artifact_id = $SourceArtifactId
        source_artifact_digest = $SourceArtifactDigest
        coordinator_repository = 'Snidget-lab/releases'
        coordinator_commit = $CoordinatorSha
        candidate_index_sha256 = $CandidateIndexSha256
        source_commit_kind = 'verified_source_candidate_artifact'
        fixture_only = $IsFixture
        package_version = $Version
        application = $Application
        product_profile = $Application
        product_id = if ($isBuyer) { $ProductId } else { $null }
        target = 'x86_64-pc-windows-msvc'
        offline_public_keyring_fingerprint = if ($isBuyer) { $LicenseFingerprint } else { $null }
        artifact_public_keys_fingerprint = $ArtifactFingerprint
        update_manifest = if ($isBuyer) { 'update-manifest-v1.json' } else { $null }
        update_manifest_key_id = if ($isBuyer) { $UpdateKeyId } else { $null }
        update_manifest_keyring_fingerprint = if ($isBuyer) { $UpdateFingerprint } else { $null }
        artifacts = @($records)
    }
    $destination = Join-Path $Directory 'release-provenance.json'
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($provenance | ConvertTo-Json -Depth 10) + "`n")
    $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }

    $checksumInputs = @(Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name)
    $lines = @($checksumInputs | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
    $checksumBytes = [Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`n") + "`n")
    $checksumPath = Join-Path $Directory 'SHA256SUMS'
    $checksumStream = [IO.File]::Open($checksumPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $checksumStream.Write($checksumBytes, 0, $checksumBytes.Length); $checksumStream.Flush($true) }
    finally { $checksumStream.Dispose(); [Array]::Clear($checksumBytes, 0, $checksumBytes.Length) }
}

function Assert-Checksums([string]$Directory) {
    $sumFile = Join-Path $Directory 'SHA256SUMS'
    $actual = @(Get-Content -LiteralPath $sumFile)
    $inputs = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object Name -CNE 'SHA256SUMS' | Sort-Object Name)
    $expected = @($inputs | ForEach-Object { "$(Get-FileSha256 $_.FullName) *$($_.Name)" })
    if ($actual.Count -ne $expected.Count -or ($actual -join "`n") -cne ($expected -join "`n")) {
        throw 'Package staging checksums do not match the exact buyer/seller files.'
    }
}

$artifactSigner = Resolve-RegularFile $ArtifactSignerPath 'Coordinator artifact signer'
$updateSigner = Resolve-RegularFile $UpdateManifestSignerPath 'Coordinator update-manifest signer'
$candidateValidator = Resolve-RegularFile $CandidateValidatorPath 'Candidate validator'
$authenticodeSigner = Resolve-RegularFile $AuthenticodeSignerPath 'Coordinator Authenticode signer'
$packageBuilder = Resolve-RegularFile $PackageBuilderPath 'Coordinator package builder'
Assert-ArtifactPublicKeys $BuyerArtifactPublicKeys $BuyerArtifactKeyFingerprint 'Buyer' $artifactSigner
Assert-ArtifactPublicKeys $SellerArtifactPublicKeys $SellerArtifactKeyFingerprint 'Seller' $artifactSigner
Assert-LicensePublicKeyring $LicensePublicKeyring $ExpectedProductId $LicenseKeyringFingerprint $artifactSigner

$licenseKeyring = [regex]::Split($LicensePublicKeyring, "`r?`n")
$updateKeyEntries = @($UpdatePublicKeyring.Split(';') | Where-Object { $_ -ne '' })
if ($updateKeyEntries.Count -lt 1 -or $UpdatePublicKeyring.Length -gt 4096) {
    throw 'Buyer update public keyring is missing or exceeds its supported bound.'
}
$updateSeed = Get-ProcessEnvironment 'HEAT3_UPDATE_SIGNING_SEED'
$buyerArtifactSeed = Get-ProcessEnvironment 'HEAT3_ARTIFACT_SIGNING_SEED'
$sellerArtifactSeed = Get-ProcessEnvironment 'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED'
foreach ($seed in @($updateSeed, $buyerArtifactSeed, $sellerArtifactSeed)) {
    if ($seed -cnotmatch '^[0-9a-f]{64}$') { throw 'A required coordinator signing seed is missing or malformed.' }
}
$authMaterial = @{}
foreach ($app in @('buyer', 'seller')) {
    $prefix = if ($app -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
    $selfSigned = Get-ProcessEnvironment "${prefix}_SELF_SIGNED"
    $pin = Get-ProcessEnvironment "${prefix}_CERT_SHA256"
    $pfx = Get-ProcessEnvironment "${prefix}_CERT_BASE64"
    $password = Get-ProcessEnvironment "${prefix}_CERT_PASSWORD"
    if ($selfSigned -cne '1' -or $pin -cnotmatch '^[0-9a-f]{64}$' -or
        [string]::IsNullOrWhiteSpace($pfx) -or [string]::IsNullOrWhiteSpace($password)) {
        throw "$app requires its independently pinned self-signed Authenticode certificate and protected PFX inputs."
    }
    $authMaterial[$app] = @{ Pin = $pin; PfxBase64 = $pfx; Password = $password }
}

$candidatePath = [IO.Path]::GetFullPath($CandidateDirectory)
$outputPath = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd([char[]]@([char]92, [char]47))
if ((Test-PathContains $candidatePath $outputPath) -or (Test-PathContains $outputPath $candidatePath)) {
    throw 'Candidate and package output directories must be separate, non-overlapping paths.'
}
$candidateArguments = @{
    CandidateDirectory = $candidatePath
    SourceSha = $SourceSha
    SourceRunId = $SourceRunId
    SourceRunAttempt = $SourceRunAttempt
    ArtifactId = $SourceArtifactId
    ExpectedProductId = $ExpectedProductId
}
if ($FixtureOnly) { $candidateArguments.AllowFixtureOnly = $true }
$candidate = & $candidateValidator @candidateArguments
if ($candidate.CandidateIndexSha256 -cne $ExpectedCandidateIndexSha256 -or
    $candidate.ProductId -cne $ExpectedProductId) {
    throw 'Downloaded candidate index or Product ID differs from the post-approval preflight output.'
}

$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([char[]]@([char]92, [char]47)) + [IO.Path]::DirectorySeparatorChar
$tempPrefix = 'heat3-private-composer-build-'
$workRoot = [IO.Path]::GetFullPath((Join-Path $tempRoot ($tempPrefix + [guid]::NewGuid().ToString('N'))))
if (-not $workRoot.StartsWith($tempRoot + $tempPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $workRoot)) {
    throw 'Could not allocate an owned private package-composition directory.'
}

$outputCreated = $false
try {
    New-Item -ItemType Directory -Path $workRoot | Out-Null
    if (Test-Path -LiteralPath $outputPath) {
        $outputItem = Get-Item -LiteralPath $outputPath -Force
        if (-not $outputItem.PSIsContainer -or ($outputItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            @(Get-ChildItem -LiteralPath $outputPath -Force).Count -ne 0) {
            throw 'Package output must be a new empty directory so stale products cannot be reused.'
        }
    } else {
        New-Item -ItemType Directory -Path $outputPath | Out-Null
        $outputCreated = $true
    }
    $buyerOutput = Join-Path $outputPath 'buyer'
    $sellerOutput = Join-Path $outputPath 'seller'
    New-Item -ItemType Directory -Path $buyerOutput,$sellerOutput | Out-Null

    $buyerWork = Join-Path $workRoot 'buyer'
    $sellerWork = Join-Path $workRoot 'seller'
    New-Item -ItemType Directory -Path $buyerWork,$sellerWork | Out-Null
    $buyerExe = Join-Path $buyerWork 'heat3_povorotnik.exe'
    $buyerHelper = Join-Path $buyerWork 'heat-update-helper.exe'
    $sellerExe = Join-Path $sellerWork 'heat-license-manager.exe'
    Copy-Item -LiteralPath (Join-Path $candidatePath 'buyer\heat3_povorotnik.exe') -Destination $buyerExe
    Copy-Item -LiteralPath (Join-Path $candidatePath 'buyer\heat-update-helper.exe') -Destination $buyerHelper
    Copy-Item -LiteralPath (Join-Path $candidatePath 'seller\heat-license-manager.exe') -Destination $sellerExe

    Invoke-PinnedAuthenticode buyer Sign @($buyerExe, $buyerHelper) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Sign @($sellerExe) $authenticodeSigner $authMaterial.seller
    Invoke-PinnedAuthenticode buyer Verify @($buyerExe, $buyerHelper) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Verify @($sellerExe) $authenticodeSigner $authMaterial.seller

    $buyerIntegrity = "$buyerExe.integrity"
    $sellerIntegrity = "$sellerExe.integrity"
    foreach ($binary in @(
        [pscustomobject]@{ Application = 'buyer'; Path = $buyerExe; Version = $candidate.BuyerVersion; Keys = $BuyerArtifactPublicKeys; Fingerprint = $BuyerArtifactKeyFingerprint; KeyId = $BuyerArtifactKeyId; Product = $ExpectedProductId },
        [pscustomobject]@{ Application = 'buyer'; Path = $buyerHelper; Version = $candidate.BuyerVersion; Keys = $BuyerArtifactPublicKeys; Fingerprint = $BuyerArtifactKeyFingerprint; KeyId = $BuyerArtifactKeyId; Product = $ExpectedProductId },
        [pscustomobject]@{ Application = 'seller'; Path = $sellerExe; Version = $candidate.SellerVersion; Keys = $SellerArtifactPublicKeys; Fingerprint = $SellerArtifactKeyFingerprint; KeyId = $SellerArtifactKeyId; Product = '' }
    )) {
        Invoke-ArtifactSign sign $binary.Application $binary.Path $binary.Version $binary.Keys `
            $binary.Fingerprint $binary.KeyId $binary.Product $artifactSigner
        Invoke-ArtifactSign verify $binary.Application $binary.Path $binary.Version $binary.Keys `
            $binary.Fingerprint $binary.KeyId $binary.Product $artifactSigner
    }

    & $packageBuilder -BuyerExecutable $buyerExe -BuyerIntegrity $buyerIntegrity `
        -BuyerUpdateHelper $buyerHelper -SellerExecutable $sellerExe -SellerIntegrity $sellerIntegrity `
        -BuyerOutputDirectory $buyerOutput -SellerOutputDirectory $sellerOutput `
        -BuyerVersion $candidate.BuyerVersion -SellerVersion $candidate.SellerVersion `
        -ArchiveDate $ArchiveDate -WixRoot $WixRoot | Out-Null

    $buyerMsi = Join-Path $buyerOutput "heat3_povorotnik-$($candidate.BuyerVersion).msi"
    $buyerZip = Join-Path $buyerOutput "heat3_povorotnik-$($candidate.BuyerVersion)-$ArchiveDate.zip"
    $sellerMsi = Join-Path $sellerOutput "heat-license-manager-$($candidate.SellerVersion).msi"
    $sellerZip = Join-Path $sellerOutput "heat-license-manager-$($candidate.SellerVersion)-$ArchiveDate.zip"

    Invoke-PinnedAuthenticode buyer Sign @($buyerMsi) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Sign @($sellerMsi) $authenticodeSigner $authMaterial.seller
    Invoke-PinnedAuthenticode buyer Verify @($buyerMsi) $authenticodeSigner $authMaterial.buyer
    Invoke-PinnedAuthenticode seller Verify @($sellerMsi) $authenticodeSigner $authMaterial.seller

    $manifestPath = Join-Path $buyerOutput 'update-manifest-v1.json'
    & $updateSigner sign --msi $buyerMsi --manifest $manifestPath --product-id $ExpectedProductId `
        --version $candidate.BuyerVersion --keyring $UpdatePublicKeyring `
        --keyring-fingerprint $UpdateKeyringFingerprint --primary-key-id $UpdatePrimaryKeyId `
        --allowed-url-rules $allowedUrlRules `
        --signing-seed-env 'HEAT3_UPDATE_SIGNING_SEED'
    if ($LASTEXITCODE -ne 0) { throw 'Buyer update manifest signing failed.' }
    & $updateSigner verify --msi $buyerMsi --manifest $manifestPath --product-id $ExpectedProductId `
        --version $candidate.BuyerVersion --keyring $UpdatePublicKeyring `
        --keyring-fingerprint $UpdateKeyringFingerprint --primary-key-id $UpdatePrimaryKeyId `
        --allowed-url-rules $allowedUrlRules
    if ($LASTEXITCODE -ne 0) { throw 'Buyer update manifest verification failed.' }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    Assert-ZipPayload $buyerZip 'buyer' 'heat3_povorotnik.exe' $BuyerArtifactPublicKeys `
        $BuyerArtifactKeyFingerprint $candidate.BuyerVersion $ExpectedProductId $artifactSigner `
        $authenticodeSigner $workRoot $authMaterial.buyer
    Assert-ZipPayload $sellerZip 'seller' 'heat-license-manager.exe' $SellerArtifactPublicKeys `
        $SellerArtifactKeyFingerprint $candidate.SellerVersion '' $artifactSigner `
        $authenticodeSigner $workRoot $authMaterial.seller

    Write-Provenance $buyerOutput 'buyer' $candidate.BuyerVersion $SourceSha $SourceRunId `
        $SourceRunAttempt $SourceArtifactId $SourceArtifactDigest $CoordinatorSha `
        $candidate.CandidateIndexSha256 $ExpectedProductId $LicenseKeyringFingerprint `
        $BuyerArtifactKeyFingerprint $UpdateKeyringFingerprint $UpdatePrimaryKeyId ([bool]$FixtureOnly)
    Write-Provenance $sellerOutput 'seller' $candidate.SellerVersion $SourceSha $SourceRunId `
        $SourceRunAttempt $SourceArtifactId $SourceArtifactDigest $CoordinatorSha `
        $candidate.CandidateIndexSha256 $ExpectedProductId $LicenseKeyringFingerprint `
        $SellerArtifactKeyFingerprint $UpdateKeyringFingerprint $UpdatePrimaryKeyId ([bool]$FixtureOnly)
    Assert-Checksums $buyerOutput
    Assert-Checksums $sellerOutput

    if ($FixtureOnly) {
        Write-Output 'PASS: synthetic buyer/seller packages, pinned EXE/MSI signatures, integrity sidecars, update manifest, provenance, and checksums were composed. Fixture provenance is marked non-publishable.'
    } else {
        Write-Output "PASS: verified source candidate composed into isolated buyer/seller staging for versions $($candidate.BuyerVersion) and $($candidate.SellerVersion). No network or publication action was performed."
    }
} finally {
    foreach ($name in @(
        'HEAT3_ARTIFACT_SIGNING_SEED','HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED','HEAT3_UPDATE_SIGNING_SEED',
        'HEAT3_CODESIGN_CERT_BASE64','HEAT3_CODESIGN_CERT_PASSWORD',
        'HEAT_LICENSE_MANAGER_CODESIGN_CERT_BASE64','HEAT_LICENSE_MANAGER_CODESIGN_CERT_PASSWORD'
    )) { Set-ProcessEnvironment $name $null }
    foreach ($material in $authMaterial.Values) { $material.PfxBase64 = $null; $material.Password = $null }
    if (Test-Path -LiteralPath $workRoot) {
        $resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $workRoot).Path)
        if (-not $resolved.StartsWith($tempRoot + $tempPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a package-composition directory outside its owned temp prefix.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($outputCreated -and (Test-Path -LiteralPath $outputPath) -and
        @(Get-ChildItem -LiteralPath $outputPath -Force).Count -eq 0) {
        Remove-Item -LiteralPath $outputPath -Force -ErrorAction SilentlyContinue
    }
}
