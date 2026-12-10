param(
    [Parameter(Mandatory = $true)][ValidateSet('Prepare', 'Validate', 'Publish')][string]$Mode,
    [Parameter(Mandatory = $true)][string]$StageDirectory,
    [string]$PrivateArchiveReleaseId,
    [Parameter(Mandatory = $true)][string]$BuyerRepository,
    [Parameter(Mandatory = $true)][string]$BuyerReleaseUrl,
    [Parameter(Mandatory = $true)][string]$ExpectedProductId,
    [Parameter(Mandatory = $true)][string]$LicenseKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactPublicKeys,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdatePublicKeyring,
    [Parameter(Mandatory = $true)][string]$UpdateKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdateManifestKeyId,
    [Parameter(Mandatory = $true)][string]$BuyerAuthenticodePin,
    [string]$ArtifactVerifierPath = (Join-Path $PSScriptRoot 'heat3-artifact-sign\target\debug\heat3-artifact-sign.exe'),
    [string]$UpdateManifestVerifierPath = (Join-Path $PSScriptRoot 'heat3-update-manifest\target\debug\heat3-update-manifest.exe'),
    [string]$AuthenticodeVerifierPath = (Join-Path $PSScriptRoot 'sign-authenticode.ps1'),
    [string]$ApiRoot = 'https://api.github.com',
    [switch]$FixtureOnly
)

$ErrorActionPreference = 'Stop'
if ($BuyerRepository -cne 'Snidget-lab/releases' -or
    $BuyerReleaseUrl -cne 'https://github.com/Snidget-lab/releases/releases/') {
    throw 'Buyer destination must be the approved shared public release feed.'
}
$script:ArchiveRepository = 'Snidget-lab/heat-toolkit'
$script:PublicRepository = $BuyerRepository
$script:BuyerReleaseUrl = $BuyerReleaseUrl
$script:AllowedUrlRules = "github.com|/$BuyerRepository/releases/"
$script:AllowedBuyerNames = @(
    'heat3_povorotnik-{0}.msi',
    'heat3_povorotnik-{0}-{1}.zip',
    'update-manifest-v1.json',
    'release-provenance.json',
    'SHA256SUMS'
)

function Get-Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

. (Join-Path $PSScriptRoot 'buyer-disclosure.ps1')

function Assert-RegularDirectory([string]$Path, [string]$Purpose) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "$Purpose must be a real directory, not a file or link."
    }
    return [IO.Path]::GetFullPath($item.FullName).TrimEnd([char[]]@([char]92, [char]47))
}

function Assert-ApiRoot {
    $uri = [uri]$ApiRoot
    if ($uri.Scheme -cne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.Port -ne 443) {
        throw 'GitHub API transport must use an HTTPS origin without user information or query data.'
    }
    if ($FixtureOnly) {
        if ($uri.Host -cne 'api.github.test' -or
            $ExpectedProductId -cne '00000000000000000000000000000001') {
            throw 'Fixture publication is limited to the reserved fixture product and fake API origin.'
        }
    } elseif ($uri.Host -cne 'api.github.com') {
        throw 'Production GitHub API calls are limited to api.github.com.'
    }
    return $uri.AbsoluteUri.TrimEnd('/')
}

function Invoke-GitHubJson([string]$Method, [string]$Path, [object]$Body, [string]$Token,
    [int[]]$ExpectedStatus = @(200)) {
    $api = Assert-ApiRoot
    if ([string]::IsNullOrWhiteSpace($Token)) { throw 'A repository-scoped GitHub token is required for this request.' }
    $headers = @{
        Accept = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = '2022-11-28'
        Authorization = "Bearer $Token"
    }
    $request = @{
        Method = $Method
        Uri = "$api/$Path"
        Headers = $headers
        TimeoutSec = 60
        MaximumRedirection = 0
        SkipHttpErrorCheck = $true
    }
    if ($null -ne $Body) {
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = $Body | ConvertTo-Json -Depth 12 -Compress
    }
    try { $response = Invoke-WebRequest @request }
    catch { throw 'GitHub API transport failed; response details were withheld.' }
    $status = [int]$response.StatusCode
    if ($status -notin $ExpectedStatus) { throw "GitHub API request failed with HTTP $status; response details were withheld." }
    $data = $null
    if (-not [string]::IsNullOrWhiteSpace([string]$response.Content)) {
        # Preserve the root JSON shape, including zero/one-element arrays.
        try { $data = ConvertFrom-Json -InputObject ([string]$response.Content) -NoEnumerate -ErrorAction Stop }
        catch { throw 'GitHub API returned invalid JSON; response details were withheld.' }
    }
    return [pscustomobject]@{ Status = $status; Data = $data }
}

function Download-GitHubAsset([string]$ApiPath, [string]$Token, [string]$Destination) {
    $api = Assert-ApiRoot
    $headers = @{
        Accept = 'application/octet-stream'
        'X-GitHub-Api-Version' = '2022-11-28'
        Authorization = "Bearer $Token"
    }
    try {
        $response = Invoke-WebRequest -Method GET -Uri "$api/$ApiPath" -Headers $headers `
            -OutFile $Destination -TimeoutSec 180 -MaximumRedirection 0 -SkipHttpErrorCheck
    } catch { throw 'Private release asset download failed; response details were withheld.' }
    $status = [int]$response.StatusCode
    if ($status -eq 302) {
        $location = [string]$response.Headers['Location']
        if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }
        if ([string]::IsNullOrWhiteSpace($location)) { throw 'GitHub asset redirect has no destination.' }
        $uri = [uri]$location
        if ($uri.Scheme -cne 'https' -or $uri.UserInfo -or $uri.Fragment -or
            $uri.Host -cnotin @('release-assets.githubusercontent.com', 'objects.githubusercontent.com')) {
            throw 'GitHub asset redirect left the approved HTTPS release-asset hosts.'
        }
        try {
            $redirect = Invoke-WebRequest -Method GET -Uri $uri.AbsoluteUri -OutFile $Destination `
                -TimeoutSec 180 -MaximumRedirection 0 -SkipHttpErrorCheck
        } catch { throw 'Signed release asset download failed; response details were withheld.' }
        if ([int]$redirect.StatusCode -ne 200) { throw 'Signed release asset download returned an unexpected status.' }
    } elseif ($status -ne 200) {
        throw "GitHub asset download failed with HTTP $status; response details were withheld."
    }
    if (-not (Test-Path -LiteralPath $Destination -PathType Leaf) -or
        (Get-Item -LiteralPath $Destination).Length -le 0) {
        throw 'GitHub asset download produced an empty file.'
    }
}

function Assert-CanonicalIndex([object]$Index) {
    if ($Index.schema_version -ne 4 -or
        $Index.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $Index.source_ref -cne 'refs/heads/main' -or
        $Index.source_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $Index.source_run_id -cnotmatch '^[1-9][0-9]{0,18}$' -or
        $Index.source_run_attempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
        $Index.source_artifact_id -cnotmatch '^[1-9][0-9]{0,18}$' -or
        $Index.source_artifact_digest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        $Index.coordinator_repository -cne 'Snidget-lab/releases' -or
        $Index.coordinator_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $Index.buyer_repository -cne $script:PublicRepository -or
        $Index.buyer_release_url -cne $script:BuyerReleaseUrl -or
        $Index.candidate_index_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $Index.product_id -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$' -or
        $Index.product_id -cne $ExpectedProductId -or
        $Index.version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $Index.seller_version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $Index.license_keyring_fingerprint -cne $LicenseKeyringFingerprint -or
        $Index.buyer_artifact_key_fingerprint -cne $BuyerArtifactKeyFingerprint -or
        $Index.update_keyring_fingerprint -cne $UpdateKeyringFingerprint -or
        $Index.update_manifest_key_id -cne $UpdateManifestKeyId -or
        @($Index.bundles).Count -ne 2) {
        throw 'Private archive index identity or approved trust pins are invalid.'
    }
    $expectedTag = "heat3-$($Index.product_id)-v$($Index.version)-lm-v$($Index.seller_version)-$($Index.source_commit.Substring(0, 12))-r$($Index.source_run_id)"
    if ($Index.archive_release_tag -cne $expectedTag) { throw 'Private archive release tag does not match the signed source lineage.' }
    $buyers = @($Index.bundles | Where-Object product_profile -CEQ 'buyer')
    $sellers = @($Index.bundles | Where-Object product_profile -CEQ 'seller')
    if ($buyers.Count -ne 1 -or $sellers.Count -ne 1) { throw 'Signed archive index must contain exactly one buyer and seller bundle record.' }
    return [pscustomobject]@{ Buyer = $buyers[0]; Seller = $sellers[0] }
}

function Verify-IndexSignature([string]$IndexPath, [string]$SignaturePath, [object]$Index) {
    if ([string]::IsNullOrWhiteSpace($UpdatePublicKeyring) -or
        $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$' -or
        -not (Test-Path -LiteralPath $UpdateManifestVerifierPath -PathType Leaf)) {
        throw 'Approved update-signing public keyring and verifier are required.'
    }
    & $UpdateManifestVerifierPath verify-archive-index `
        --index $IndexPath --signature $SignaturePath `
        --product-id $Index.product_id --version $Index.version `
        --repository $BuyerRepository `
        --keyring $UpdatePublicKeyring --keyring-fingerprint $UpdateKeyringFingerprint `
        --primary-key-id $UpdateManifestKeyId `
        --allowed-url-rules $script:AllowedUrlRules
    if ($LASTEXITCODE -ne 0) { throw 'Private archive index signature verification failed.' }
}

function Assert-ArchiveAssetMetadata([object[]]$Assets, [object]$Index, [object]$Bundles, [string]$IndexPath, [string]$SignaturePath) {
    $expectedNames = @('archive-index.json', 'archive-index.sig.json', $Bundles.Buyer.name, $Bundles.Seller.name)
    if ($Assets.Count -ne $expectedNames.Count -or
        @($Assets | Where-Object { $_.name -cnotin $expectedNames }).Count -gt 0 -or
        @($expectedNames | Where-Object { @($Assets | Where-Object name -CEQ $_).Count -ne 1 }).Count -gt 0) {
        throw 'Private archive release assets do not match the signed index and two-bundle inventory.'
    }
    foreach ($asset in $Assets) {
        if ([long]$asset.id -le 0 -or $asset.state -cne 'uploaded' -or [long]$asset.size -le 0 -or
            $asset.digest -cnotmatch '^sha256:[0-9a-f]{64}$') {
            throw 'Private archive release contains incomplete asset metadata.'
        }
        $maxBytes = if ($asset.name -ceq 'archive-index.json') { 1048576 }
            elseif ($asset.name -ceq 'archive-index.sig.json') { 16384 }
            else { 2000000000 }
        if ([long]$asset.size -gt $maxBytes) { throw 'Private archive asset exceeds its allowed size.' }
    }
    $indexAsset = @($Assets | Where-Object name -CEQ 'archive-index.json')
    $signatureAsset = @($Assets | Where-Object name -CEQ 'archive-index.sig.json')
    if ($indexAsset.Count -ne 1 -or $signatureAsset.Count -ne 1 -or
        [long]$indexAsset[0].size -ne [long](Get-Item -LiteralPath $IndexPath).Length -or
        $indexAsset[0].digest -cne "sha256:$(Get-Hash $IndexPath)" -or
        [long]$signatureAsset[0].size -ne [long](Get-Item -LiteralPath $SignaturePath).Length -or
        $signatureAsset[0].digest -cne "sha256:$(Get-Hash $SignaturePath)") {
        throw 'Private archive index or signature read-back differs from the exact locally verified bytes.'
    }
    foreach ($bundle in @($Bundles.Buyer, $Bundles.Seller)) {
        $remote = @($Assets | Where-Object name -CEQ $bundle.name)
        if ($remote.Count -ne 1 -or $remote[0].digest -cne "sha256:$($bundle.sha256)" -or
            [long]$remote[0].size -ne [long]$bundle.size_bytes) {
            throw 'Private archive release bundle metadata differs from its signed index.'
        }
    }
    return $expectedNames
}

function Read-BoundedZipText([IO.Compression.ZipArchiveEntry]$Entry, [int]$MaxBytes) {
    if ($Entry.Length -le 0 -or $Entry.Length -gt $MaxBytes) { throw 'Buyer bundle text file exceeds its limit.' }
    $stream = $Entry.Open()
    try {
        $memory = [IO.MemoryStream]::new()
        try {
            $stream.CopyTo($memory)
            if ($memory.Length -ne $Entry.Length -or $memory.Length -gt $MaxBytes) { throw 'Buyer bundle entry length changed.' }
            return [Text.Encoding]::UTF8.GetString($memory.ToArray())
        } finally { $memory.Dispose() }
    } finally { $stream.Dispose() }
}

function Copy-ZipEntry([IO.Compression.ZipArchiveEntry]$Entry, [string]$Destination, [long]$MaxBytes) {
    if ($Entry.Length -le 0 -or $Entry.Length -gt $MaxBytes -or $Entry.FullName -match '[\\/:\x00-\x1f]') {
        throw 'Buyer bundle contains an unsafe path or oversized entry.'
    }
    $unixType = ($Entry.ExternalAttributes -shr 16) -band 0xF000
    if ($unixType -eq 0xA000) { throw 'Buyer bundle contains a symbolic link.' }
    $source = $Entry.Open()
    $target = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $source.CopyTo($target)
        $target.Flush($true)
        if ($target.Length -ne $Entry.Length) { throw 'Buyer bundle entry length changed during extraction.' }
    } finally { $target.Dispose(); $source.Dispose() }
}

function Expand-BuyerBundle([string]$BundlePath, [object]$Index, [object]$Bundle, [string]$BuyerDirectory) {
    $archive = Get-Item -LiteralPath $BundlePath -Force
    if (($archive.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $archive.Length -ne [long]$Bundle.size_bytes -or (Get-Hash $BundlePath) -cne $Bundle.sha256) {
        throw 'Buyer archive bundle size or SHA-256 does not match its signed index.'
    }
    $version = [string]$Index.version
    $dateMatch = [regex]::Match([string]$Bundle.name, "^heat3-$([regex]::Escape($Index.product_id))-v$([regex]::Escape($version))-lm-v[0-9]+\.[0-9]+\.[0-9]+-$([regex]::Escape($Index.source_commit.Substring(0, 12)))-r$([regex]::Escape([string]$Index.source_run_id))-buyer\.zip$")
    if (-not $dateMatch.Success) { throw 'Buyer bundle filename does not match the signed release lineage.' }
    if (@($Bundle.files).Count -ne 5) { throw 'Buyer bundle index must list exactly five public assets.' }
    $expectedNames = @(
        "heat3_povorotnik-$version.msi",
        'update-manifest-v1.json',
        'release-provenance.json',
        'SHA256SUMS'
    )
    $expectedZipPattern = '^heat3_povorotnik-' + [regex]::Escape($version) + '-[0-9]{8}\.zip$'
    $zipNames = @($Bundle.files | Where-Object { $_.name -cmatch $expectedZipPattern } | ForEach-Object name)
    if ($zipNames.Count -ne 1) { throw 'Buyer bundle must contain one versioned and dated ZIP.' }
    $expectedNames += $zipNames[0]
    $entriesByName = @{}
    foreach ($record in @($Bundle.files)) {
        if ($record.name -isnot [string] -or $record.name -match '[\\/:\x00-\x1f]' -or
            $record.name -cnotin $expectedNames -or $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
            [long]$record.size_bytes -le 0 -or $entriesByName.ContainsKey($record.name)) {
            throw 'Signed buyer bundle inventory contains an invalid or duplicate asset.'
        }
        $entriesByName[$record.name] = $record
    }
    if ($entriesByName.Count -ne 5 -or @($expectedNames | Where-Object { -not $entriesByName.ContainsKey($_) }).Count -gt 0) {
        throw 'Signed buyer bundle inventory differs from the exact public allowlist.'
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($BundlePath)
    try {
        $actualEntries = @($zip.Entries)
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($actualEntries.Count -ne 5) { throw 'Buyer ZIP must contain only the five signed public assets.' }
        if (Test-Path -LiteralPath $BuyerDirectory) {
            [void](Assert-RegularDirectory $BuyerDirectory 'Buyer package staging path')
            $existing = @(Get-ChildItem -LiteralPath $BuyerDirectory -Force)
            if ($existing.Count -gt 0 -and (@($existing | Where-Object { $_.PSIsContainer }).Count -gt 0 -or
                @($existing | Where-Object Name -cnotin $expectedNames).Count -gt 0)) {
                throw 'Buyer staging directory contains unapproved files.'
            }
        } else {
            New-Item -ItemType Directory -Path $BuyerDirectory -ErrorAction Stop | Out-Null
        }
        foreach ($entry in $actualEntries) {
            if ($entry.FullName -cnotin $expectedNames -or -not $seen.Add($entry.FullName) -or
                $entry.FullName.EndsWith('/') -or $entry.Length -gt 1000000000) {
                throw 'Buyer bundle contains an unexpected, duplicate, nested, or oversized entry.'
            }
            $max = if ($entry.FullName -like '*.msi' -or $entry.FullName -like '*.zip') { 1000000000 } else { 1024 * 1024 }
            $destination = Join-Path $BuyerDirectory $entry.FullName
            if (-not (Test-Path -LiteralPath $destination)) { Copy-ZipEntry $entry $destination $max }
        }
    } finally { $zip.Dispose() }

    foreach ($name in $expectedNames) {
        $path = Join-Path $BuyerDirectory $name
        $record = $entriesByName[$name]
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-Item -LiteralPath $path).Length -ne [long]$record.size_bytes -or
            (Get-Hash $path) -cne $record.sha256) {
            throw "Buyer asset '$name' does not match its signed bundle index."
        }
    }
    return [pscustomobject]@{ Names = $expectedNames; ZipName = $zipNames[0] }
}

function Assert-BuyerPayload([object]$Index, [string]$BuyerDirectory, [string]$ZipName) {
    $version = [string]$Index.version
    $files = @(Get-ChildItem -LiteralPath $BuyerDirectory -File -Force)
    if ($files.Count -ne 5 -or @($files | Where-Object Name -cnotin @(
        "heat3_povorotnik-$version.msi", $ZipName, 'update-manifest-v1.json', 'release-provenance.json', 'SHA256SUMS'
    )).Count -gt 0) {
        throw 'Buyer staging directory does not match the exact five-file publication allowlist.'
    }
    $msiPath = Join-Path $BuyerDirectory "heat3_povorotnik-$version.msi"
    $zipPath = Join-Path $BuyerDirectory $ZipName
    $manifestPath = Join-Path $BuyerDirectory 'update-manifest-v1.json'
    $provenancePath = Join-Path $BuyerDirectory 'release-provenance.json'
    $provenance = Get-Content -LiteralPath $provenancePath -Raw | ConvertFrom-Json -ErrorAction Stop
    if ($provenance.schema_version -ne 7 -or
        $provenance.source_repository -cne $Index.source_repository -or
        $provenance.source_commit -cne $Index.source_commit -or
        $provenance.source_ref -cne $Index.source_ref -or
        $provenance.source_run_id -cne $Index.source_run_id -or
        $provenance.source_run_attempt -cne $Index.source_run_attempt -or
        $provenance.source_artifact_id -cne $Index.source_artifact_id -or
        $provenance.source_artifact_digest -cne $Index.source_artifact_digest -or
        $provenance.coordinator_repository -cne $Index.coordinator_repository -or
        $provenance.coordinator_commit -cne $Index.coordinator_commit -or
        $provenance.candidate_index_sha256 -cne $Index.candidate_index_sha256 -or
        $provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $provenance.application -cne 'buyer' -or $provenance.product_profile -cne 'buyer' -or
        $provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $provenance.package_version -cne $version -or
        $provenance.product_id -cne $Index.product_id -or
        $provenance.fixture_only -ne [bool]$FixtureOnly -or
        $provenance.offline_public_keyring_fingerprint -cne $LicenseKeyringFingerprint -or
        $provenance.artifact_public_keys_fingerprint -cne $BuyerArtifactKeyFingerprint -or
        $provenance.update_manifest -cne 'update-manifest-v1.json' -or
        $provenance.update_manifest_keyring_fingerprint -cne $UpdateKeyringFingerprint -or
        $provenance.update_manifest_key_id -cne $UpdateManifestKeyId) {
        throw 'Buyer provenance does not match the signed source lineage, product, trust pins, and release mode.'
    }
    $records = @($provenance.artifacts)
    if ($records.Count -ne 3) { throw 'Buyer provenance must bind exactly the MSI, ZIP, and update manifest.' }
    $boundNames = @("heat3_povorotnik-$version.msi", $ZipName, 'update-manifest-v1.json')
    foreach ($record in $records) {
        if ($record.name -cnotin $boundNames -or $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
            [long]$record.size_bytes -le 0) { throw 'Buyer provenance contains an invalid artifact record.' }
        $path = Join-Path $BuyerDirectory $record.name
        $signatureState = if ($record.name -like '*.msi') { @('Valid', 'PinnedSelfSigned') }
            elseif ($record.name -like '*.zip') { @('ContainedSignedExecutable') }
            else { @('Ed25519SignedUpdateManifest') }
        if ($record.authenticode -cnotin $signatureState -or
            (Get-Item -LiteralPath $path).Length -ne [long]$record.size_bytes -or
            (Get-Hash $path) -cne $record.sha256) {
            throw "Buyer provenance does not bind the exact signed bytes for '$($record.name)'."
        }
    }
    foreach ($name in $boundNames) {
        if (@($records | Where-Object name -CEQ $name).Count -ne 1) { throw "Buyer provenance is missing '$name'." }
    }
    $sumPaths = @($msiPath, $zipPath, $manifestPath, $provenancePath)
    $sumInputs = @($sumPaths | ForEach-Object { Get-Item -LiteralPath $_ })
    $expectedSums = @($sumInputs | Sort-Object Name | ForEach-Object { "$(Get-Hash $_.FullName) *$($_.Name)" })
    $actualSums = @(Get-Content -LiteralPath (Join-Path $BuyerDirectory 'SHA256SUMS') | Where-Object { $_ -ne '' })
    if ($actualSums.Count -ne $expectedSums.Count -or ($actualSums -join "`n") -cne ($expectedSums -join "`n")) {
        throw 'Buyer SHA256SUMS does not match the exact allowlisted assets.'
    }

    & $UpdateManifestVerifierPath verify --msi $msiPath --manifest $manifestPath `
        --product-id $Index.product_id --version $version `
        --repository $BuyerRepository `
        --keyring $UpdatePublicKeyring --keyring-fingerprint $UpdateKeyringFingerprint `
        --primary-key-id $UpdateManifestKeyId --allowed-url-rules $script:AllowedUrlRules
    if ($LASTEXITCODE -ne 0) { throw 'Buyer update manifest signature or product URL verification failed.' }

    $payloadDirectory = Join-Path $StageDirectory 'verify-payload'
    if (Test-Path -LiteralPath $payloadDirectory) {
        $payloadItem = Get-Item -LiteralPath $payloadDirectory -Force
        if (-not $payloadItem.PSIsContainer -or ($payloadItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Buyer verification payload path must be a real directory.'
        }
        if (@(Get-ChildItem -LiteralPath $payloadDirectory -Force -Recurse | Where-Object {
            $_.Attributes -band [IO.FileAttributes]::ReparsePoint
        }).Count -gt 0) { throw 'Refusing to remove a buyer verification payload containing links.' }
        Remove-Item -LiteralPath $payloadDirectory -Recurse -Force
    }
    New-Item -ItemType Directory -Path $payloadDirectory | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entries = @($zip.Entries)
        $exeName = 'heat3_povorotnik.exe'
        $sidecarName = "$exeName.integrity"
        if ($entries.Count -ne 2 -or @($entries | Where-Object FullName -CEQ $exeName).Count -ne 1 -or
            @($entries | Where-Object FullName -CEQ $sidecarName).Count -ne 1) {
            throw 'Buyer update ZIP must contain only the executable and its integrity sidecar.'
        }
        foreach ($entry in $entries) { Copy-ZipEntry $entry (Join-Path $payloadDirectory $entry.FullName) 536870912 }
    } finally { $zip.Dispose() }
    # Inspect the actual verified buyer payload, including decompressed ZIP
    # members. Raw MSI scanning does not decode its embedded CAB/streams.
    Assert-BuyerDisclosureScreen $Index @(
        $msiPath, $zipPath, $manifestPath,
        (Join-Path $payloadDirectory 'heat3_povorotnik.exe'),
        (Join-Path $payloadDirectory 'heat3_povorotnik.exe.integrity')
    )
    if (-not $FixtureOnly) {
        if ($BuyerAuthenticodePin -cnotmatch '^[0-9a-f]{64}$' -or
            -not (Test-Path -LiteralPath $ArtifactVerifierPath -PathType Leaf) -or
            -not (Test-Path -LiteralPath $AuthenticodeVerifierPath -PathType Leaf)) {
            throw 'Approved buyer Authenticode pin and artifact verifier are required.'
        }
        & $ArtifactVerifierPath verify --binary (Join-Path $payloadDirectory 'heat3_povorotnik.exe') `
            --application buyer --product-id $Index.product_id --version $version `
        --repository $BuyerRepository `
            --public-keys $BuyerArtifactPublicKeys --fingerprint $BuyerArtifactKeyFingerprint
        if ($LASTEXITCODE -ne 0) { throw 'Buyer executable integrity signature verification failed.' }
        [Environment]::SetEnvironmentVariable('HEAT3_CODESIGN_SELF_SIGNED', '1', 'Process')
        [Environment]::SetEnvironmentVariable('HEAT3_CODESIGN_CERT_SHA256', $BuyerAuthenticodePin, 'Process')
        try {
            & $AuthenticodeVerifierPath -Application buyer -Action Verify -Files @(
                $msiPath,
                (Join-Path $payloadDirectory 'heat3_povorotnik.exe')
            ) | Out-Null
        } finally {
            [Environment]::SetEnvironmentVariable('HEAT3_CODESIGN_SELF_SIGNED', $null, 'Process')
            [Environment]::SetEnvironmentVariable('HEAT3_CODESIGN_CERT_SHA256', $null, 'Process')
        }
        Assert-BuyerMsiDisclosure $Index $msiPath `
            (Join-Path $payloadDirectory 'heat3_povorotnik.exe') `
            (Join-Path $payloadDirectory 'heat3_povorotnik.exe.integrity')
    }
    return [pscustomobject]@{ Index = $Index; ZipName = $ZipName; Names = @($files | Sort-Object Name | ForEach-Object Name) }
}

function Prepare-PrivateArchive([string]$StageRoot) {
    if ($PrivateArchiveReleaseId -cnotmatch '^[1-9][0-9]{0,18}$') { throw 'Private archive release ID must be canonical positive decimal.' }
    if ([string]::IsNullOrWhiteSpace($env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN)) {
        throw 'A private-repository contents:read token is required for archive retrieval.'
    }
    $root = Assert-ApiRoot
    $repo = (Invoke-GitHubJson GET "repos/$($script:ArchiveRepository)" $null $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN @(200)).Data
    if ($repo.full_name -cne $script:ArchiveRepository -or $repo.private -ne $true -or
        $repo.archived -eq $true -or $repo.default_branch -cne 'main') {
        throw 'Private archive repository does not meet its private staging repository contract.'
    }
    $release = (Invoke-GitHubJson GET "repos/$($script:ArchiveRepository)/releases/$PrivateArchiveReleaseId" $null `
        $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN @(200)).Data
    if ([string]$release.id -cne $PrivateArchiveReleaseId -or $release.tag_name -notmatch '^heat3-[0-9a-f]{32}-v' -or
        [string]$release.target_commitish -cnotmatch '^[0-9a-f]{40}$' -or $release.draft -ne $true -or $release.prerelease -ne $true) {
        throw 'Private archive release is not the expected unpublished exact-source-targeted draft.'
    }
    $assetRecords = @($release.assets)
    $indexAsset = @($assetRecords | Where-Object name -CEQ 'archive-index.json')
    $signatureAsset = @($assetRecords | Where-Object name -CEQ 'archive-index.sig.json')
    if ($indexAsset.Count -ne 1 -or $signatureAsset.Count -ne 1 -or
        [long]$indexAsset[0].size -gt 1048576 -or [long]$signatureAsset[0].size -gt 16384) {
        throw 'Private archive index assets are missing, oversized, or duplicated.'
    }
    $archivePath = Join-Path $StageRoot 'archive'
    $buyerPath = Join-Path $StageRoot 'buyer'
    New-Item -ItemType Directory -Path $archivePath -ErrorAction Stop | Out-Null
    Download-GitHubAsset "repos/$($script:ArchiveRepository)/releases/assets/$($indexAsset[0].id)" `
        $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN (Join-Path $archivePath 'archive-index.json')
    Download-GitHubAsset "repos/$($script:ArchiveRepository)/releases/assets/$($signatureAsset[0].id)" `
        $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN (Join-Path $archivePath 'archive-index.sig.json')
    foreach ($assetPair in @(
        [pscustomobject]@{ Metadata = $indexAsset[0]; Path = (Join-Path $archivePath 'archive-index.json') },
        [pscustomobject]@{ Metadata = $signatureAsset[0]; Path = (Join-Path $archivePath 'archive-index.sig.json') }
    )) {
        if ([long]$assetPair.Metadata.size -ne [long](Get-Item -LiteralPath $assetPair.Path).Length -or
            $assetPair.Metadata.digest -cne "sha256:$(Get-Hash $assetPair.Path)") {
            throw 'Private archive index asset differs from the GitHub release digest.'
        }
    }
    $indexPath = Join-Path $archivePath 'archive-index.json'
    if ((Get-Item -LiteralPath $indexPath).Length -gt 1048576) { throw 'Private archive index exceeds its supported size.' }
    try { $index = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Private archive index is not valid JSON.' }
    $bundles = Assert-CanonicalIndex $index
    Verify-IndexSignature $indexPath (Join-Path $archivePath 'archive-index.sig.json') $index
    if ($release.tag_name -cne $index.archive_release_tag -or $release.target_commitish -cne $index.source_commit) {
        throw 'Private release ID, tag or exact target does not match the signed archive index.'
    }
    [void](Assert-ArchiveAssetMetadata $assetRecords $index $bundles $indexPath (Join-Path $archivePath 'archive-index.sig.json'))
    $buyerAsset = @($assetRecords | Where-Object name -CEQ $bundles.Buyer.name)
    if ($buyerAsset.Count -ne 1) { throw 'Signed buyer bundle is missing from the private release.' }
    Download-GitHubAsset "repos/$($script:ArchiveRepository)/releases/assets/$($buyerAsset[0].id)" `
        $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN (Join-Path $archivePath $bundles.Buyer.name)
    $zipInfo = Expand-BuyerBundle (Join-Path $archivePath $bundles.Buyer.name) $index $bundles.Buyer $buyerPath
    [void](Assert-BuyerPayload $index $buyerPath $zipInfo.ZipName)
    Write-Output 'Private archive buyer bundle downloaded and validated; seller bundle was not requested.'
}

function Assert-PrivateArchiveInventory([object]$Index, [object]$Bundles, [string]$IndexPath, [string]$SignaturePath) {
    if ($PrivateArchiveReleaseId -cnotmatch '^[1-9][0-9]{0,18}$' -or
        [string]::IsNullOrWhiteSpace($env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN)) {
        throw 'A fresh private archive read token and exact release ID are required immediately before buyer publication.'
    }
    $repo = (Invoke-GitHubJson GET "repos/$($script:ArchiveRepository)" $null $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN @(200)).Data
    if ($repo.full_name -cne $script:ArchiveRepository -or $repo.private -ne $true -or
        $repo.archived -eq $true -or $repo.default_branch -cne 'main') {
        throw 'Private archive is not the expected private staging repository.'
    }
    $release = (Invoke-GitHubJson GET "repos/$($script:ArchiveRepository)/releases/$PrivateArchiveReleaseId" $null $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN @(200)).Data
    if ([string]$release.id -cne $PrivateArchiveReleaseId -or
        $release.tag_name -cne $Index.archive_release_tag -or
        $release.target_commitish -cne $Index.source_commit -or $release.draft -ne $true -or $release.prerelease -ne $true) {
        throw 'Private archive release identity or unpublished state changed before buyer publication.'
    }
    $remoteAssets = @($release.assets)
    [void](Assert-ArchiveAssetMetadata $remoteAssets $Index $Bundles $IndexPath $SignaturePath)
    Verify-IndexSignature $IndexPath $SignaturePath $Index
}

function Compare-Version([string]$Left, [string]$Right) {
    $leftParts = $Left.Split('.')
    $rightParts = $Right.Split('.')
    for ($i = 0; $i -lt 3; $i++) {
        $a = [System.Numerics.BigInteger]::Parse($leftParts[$i])
        $b = [System.Numerics.BigInteger]::Parse($rightParts[$i])
        if ($a -gt $b) { return 1 }
        if ($a -lt $b) { return -1 }
    }
    return 0
}

function Open-PinnedBuyerFile([string]$Path, [object]$Record) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Buyer projection input must be a regular file.'
    }
    # Windows file sharing denies concurrent writes and deletion while the
    # read handle is retained. The trusted worker must also isolate the
    # enclosing directory and OS identity from untrusted writers.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
        if ($stream.Length -ne [long]$Record.size_bytes -or $hash -cne $Record.sha256) {
            throw 'Buyer file differs from its fixed signed or projected inventory.'
        }
        $stream.Position = 0
        return $stream
    } catch { $stream.Dispose(); throw }
}

function Write-ProjectedMetadata([string]$Directory, [string]$Name, [string]$Text) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text)
    $stream = [IO.File]::Open((Join-Path $Directory $Name), [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    return [ordered]@{
        name = $Name
        sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        size_bytes = $bytes.Length
    }
}

function New-PublicBuyerProjection([object]$Validated, [string]$PrivateBuyerDirectory, [string]$PublicDirectory, [object[]]$SignedRecords) {
    # Never publish internal provenance or its checksum. Reconstruct the public
    # description from verified buyer payload bytes and approved public identity.
    $version = [string]$Validated.Index.version
    $productId = [string]$Validated.Index.product_id
    $names = @("heat3_povorotnik-$version.msi", [string]$Validated.ZipName, 'update-manifest-v1.json')
    $records = @(foreach ($name in $names) {
        $source = Join-Path $PrivateBuyerDirectory $name
        $destination = Join-Path $PublicDirectory $name
        $matches = @($SignedRecords | Where-Object name -CEQ $name)
        if ($matches.Count -ne 1) { throw 'Signed buyer asset record is missing or ambiguous.' }
        $record = [ordered]@{ name = $name; sha256 = [string]$matches[0].sha256; size_bytes = [long]$matches[0].size_bytes }
        $inputStream = Open-PinnedBuyerFile $source $record
        try {
            $outputStream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew,
                [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $inputStream.CopyTo($outputStream) } finally { $outputStream.Dispose() }
        } finally { $inputStream.Dispose() }
        $check = Open-PinnedBuyerFile $destination $record
        $check.Dispose()
        $record
    })
    $publicProvenance = [ordered]@{
        schema_version = 1
        product_id = $productId
        version = $version
        platform = 'windows-x86_64'
        artifacts = $records
    }
    $metadata = Write-ProjectedMetadata $PublicDirectory 'release-provenance.json' (($publicProvenance | ConvertTo-Json -Depth 6) + "`n")
    $allRecords = @($records + $metadata)
    $sumNames = @($names + 'release-provenance.json' | Sort-Object)
    $sums = @(foreach ($name in $sumNames) {
        $record = @($allRecords | Where-Object { $_.name -ceq $name })
        if ($record.Count -ne 1) { throw 'Public checksum inventory is ambiguous.' }
        "$($record[0].sha256) *$name"
    })
    $allRecords += Write-ProjectedMetadata $PublicDirectory 'SHA256SUMS' (($sums -join "`n") + "`n")
    return [pscustomobject]@{
        Index = $Validated.Index
        ZipName = $Validated.ZipName
        Names = @($sumNames + 'SHA256SUMS' | Sort-Object)
        Records = @($allRecords)
        PublicDirectory = $PublicDirectory
    }
}

function Get-ProjectedRecord([object]$Validated, [string]$Name) {
    $record = @($Validated.Records | Where-Object { $_.name -ceq $Name })
    if ($record.Count -ne 1) { throw 'Public projection record missing or ambiguous.' }
    return $record[0]
}

function Assert-PublicTagTarget([string]$Tag, [string]$Sha, [string]$Token, [switch]$AllowAbsent) {
    $path = [uri]::EscapeDataString($Tag)
    $ref = Invoke-GitHubJson GET "repos/$($script:PublicRepository)/git/ref/tags/$path" $null $Token @(200,404)
    if ($ref.Status -eq 404 -and $AllowAbsent) { return }
    if ($ref.Status -ne 200 -or $ref.Data.ref -cne "refs/tags/$Tag" -or
        $ref.Data.object.type -cne 'commit' -or $ref.Data.object.sha -cne $Sha) {
        throw 'Public product tag does not resolve to the exact approved coordinator commit.'
    }
}

function Get-MaxPublishedVersion([string]$ProductId, [string]$Token) {
    $maxVersion = $null
    for ($page = 1; $page -le 10; $page++) {
        $list = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases?per_page=100&page=$page" $null $Token @(200)).Data
        if ($list -isnot [array] -or $list.Count -gt 100) { throw 'Public release inventory is invalid.' }
        foreach ($item in $list) {
            if ($item.draft -eq $false -and $item.prerelease -eq $false -and
                $item.tag_name -cmatch ('^' + [regex]::Escape($ProductId) + '-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')) {
                $version = $Matches[1] + '.' + $Matches[2] + '.' + $Matches[3]
                if ($null -eq $maxVersion -or (Compare-Version $version $maxVersion) -gt 0) { $maxVersion = $version }
            }
        }
        if ($list.Count -lt 100) { break }
        if ($page -eq 10) { throw 'Product release history exceeds the bounded monotonicity scan.' }
    }
    return $maxVersion
}

function Invoke-Publication([object]$Validated) {
    if ([string]::IsNullOrWhiteSpace($env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN)) {
        throw 'A public-repository contents:write token is required only after buyer package validation.'
    }
    $token = $env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN
    $repo = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)" $null $token @(200)).Data
    if ($repo.full_name -cne $script:PublicRepository -or $repo.private -ne $false -or
        $repo.archived -eq $true -or $repo.default_branch -cne 'main') {
        throw 'Buyer publication destination is not the approved shared public release repository on main.'
    }
    $mainBranch = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/branches/main" $null $token @(200)).Data
    if ($mainBranch.name -cne 'main' -or
        [string]$mainBranch.commit.sha -cne [string]$Validated.Index.coordinator_commit -or
        (-not $FixtureOnly -and [string]$env:GITHUB_SHA -cne [string]$Validated.Index.coordinator_commit)) {
        throw 'Shared coordinator main or executing commit does not match the signed archive coordinator identity.'
    }
    $version = [string]$Validated.Index.version
    $productId = [string]$Validated.Index.product_id
    $tag = "$productId-v$version"
    $expectedFiles = @($Validated.Names)
    $expectedPath = [uri]::EscapeDataString($tag)
    $existingResponse = Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases/tags/$expectedPath" $null $token @(200, 404)
    $release = if ($existingResponse.Status -eq 200) { $existingResponse.Data } else { $null }

    $approvedSha = [string]$Validated.Index.coordinator_commit
    $maxVersion = Get-MaxPublishedVersion $productId $token
    if ($null -ne $release -and $release.draft -eq $false -and $release.prerelease -eq $false) {
        if ($release.tag_name -cne $tag -or $release.target_commitish -cne $approvedSha) { throw 'Existing public release identity conflicts with the buyer candidate.' }
        Assert-PublicTagTarget $tag $approvedSha $token
        Assert-PublicAssetsExact $release $expectedFiles $Validated
        Write-Output "Buyer release already exists with exact verified assets: $tag. No mutation performed."
        return
    }
    if ($null -ne $release) {
        if ($release.tag_name -cne $tag -or $release.draft -ne $true -or $release.prerelease -ne $false -or
            $release.target_commitish -cne $approvedSha -or $release.name -cne "HEAT3 $version" -or
            $release.body -cne "Stable buyer release for Product ID $productId.") {
            throw 'Existing product-tag draft conflicts with the validated buyer candidate.'
        }
        Assert-PublicTagTarget $tag $approvedSha $token -AllowAbsent
        if ($null -ne $maxVersion -and (Compare-Version $version $maxVersion) -le 0) {
            throw 'A draft retry is not monotonic relative to already published product versions.'
        }
    } else {
        if ($null -ne $maxVersion -and (Compare-Version $version $maxVersion) -le 0) {
            throw 'Buyer release version must be newer than the latest published version for this product.'
        }
        $ref = Invoke-GitHubJson GET "repos/$($script:PublicRepository)/git/ref/tags/$expectedPath" $null $token @(200, 404)
        if ($ref.Status -eq 200) { throw 'Product version tag already exists without a resumable release.' }
        $create = [ordered]@{
            tag_name = $tag
            target_commitish = $approvedSha
            name = "HEAT3 $version"
            body = "Stable buyer release for Product ID $productId."
            draft = $true
            prerelease = $false
            make_latest = 'false'
        }
        $release = (Invoke-GitHubJson POST "repos/$($script:PublicRepository)/releases" $create $token @(201)).Data
        if ($release.tag_name -cne $tag -or $release.draft -ne $true -or
            $release.target_commitish -cne $approvedSha) {
            throw 'New public buyer draft release does not match the requested product identity.'
        }
    }

    $assetState = @($release.assets)
    if (@($assetState | Where-Object { $_.name -cnotin $expectedFiles }).Count -gt 0) {
        throw 'Existing public buyer draft contains an asset outside the exact publication allowlist.'
    }
    foreach ($remote in $assetState) {
        $expected = Get-ProjectedRecord $Validated $remote.name
        if ($remote.digest -cne "sha256:$($expected.sha256)" -or
            [long]$remote.size -ne [long]$expected.size_bytes) {
            throw "Existing public draft asset '$($remote.name)' differs from the buyer candidate; it will not be overwritten."
        }
    }
    foreach ($name in $expectedFiles) {
        if (@($assetState | Where-Object name -CEQ $name).Count -eq 1) { continue }
        $local = Join-Path $Validated.PublicDirectory $name
        $uploadHost = if ($FixtureOnly) { 'uploads.github.test' } else { 'uploads.github.com' }
        $uploadUri = "https://$uploadHost/repos/$($script:PublicRepository)/releases/$($release.id)/assets?name=$([uri]::EscapeDataString($name))"
        $contentType = if ($name.EndsWith('.msi')) { 'application/octet-stream' }
            elseif ($name.EndsWith('.zip')) { 'application/zip' }
            elseif ($name.EndsWith('.json')) { 'application/json' }
            else { 'text/plain; charset=utf-8' }
        $headers = @{ Authorization = "Bearer $token"; Accept = 'application/vnd.github+json' }
        try {
            $uploaded = Invoke-WebRequest -Method POST -Uri $uploadUri -Headers $headers -InFile $local `
                -ContentType $contentType -TimeoutSec 180 -MaximumRedirection 0 -SkipHttpErrorCheck
        } catch { throw "Buyer asset upload failed for '$name'; response details were withheld." }
        if ([int]$uploaded.StatusCode -ne 201) { throw "Buyer asset upload failed for '$name' with HTTP $([int]$uploaded.StatusCode)." }
    }

    $draft = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases/$($release.id)" $null $token @(200)).Data
    Assert-PublicAssetsExact $draft $expectedFiles $Validated -AllowDraft
    if ($draft.id -ne $release.id -or $draft.target_commitish -cne $approvedSha) {
        throw 'Public draft identity changed before promotion.'
    }
    Assert-PublicTagTarget $tag $approvedSha $token -AllowAbsent
    $latest = Get-MaxPublishedVersion $productId $token
    if ($null -ne $latest -and (Compare-Version $version $latest) -le 0) {
        throw 'A newer or equal product version appeared before promotion.'
    }
    $patch = [ordered]@{ draft = $false; prerelease = $false; make_latest = 'false' }
    [void](Invoke-GitHubJson PATCH "repos/$($script:PublicRepository)/releases/$($release.id)" $patch $token @(200))
    $published = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases/tags/$expectedPath" $null $token @(200)).Data
    if ($published.id -ne $release.id -or $published.tag_name -cne $tag -or
        $published.draft -ne $false -or $published.prerelease -ne $false -or $published.target_commitish -cne $approvedSha) {
        throw 'Public buyer release read-back did not confirm the exact published product tag.'
    }
    Assert-PublicTagTarget $tag $approvedSha $token
    Assert-PublicAssetsExact $published $expectedFiles $Validated
    Write-Output "Buyer release published and read back with only the exact allowlist: $tag."
}

function Assert-PublicAssetsExact([object]$Release, [string[]]$ExpectedNames, [object]$Validated,
    [switch]$AllowDraft) {
    if ($Release.tag_name -cne "$($Validated.Index.product_id)-v$($Validated.Index.version)" -or
        $Release.prerelease -ne $false -or ($AllowDraft -and $Release.draft -ne $true)) {
        throw 'Public release read-back identity or draft state is invalid.'
    }
    $assets = @($Release.assets)
    if ($assets.Count -ne $ExpectedNames.Count -or
        @($assets | Where-Object { $_.name -cnotin $ExpectedNames }).Count -gt 0) {
        throw 'Public release read-back contains missing or unexpected assets.'
    }
    foreach ($name in $ExpectedNames) {
        $expected = Get-ProjectedRecord $Validated $name
        $remote = @($assets | Where-Object name -CEQ $name)
        if ($remote.Count -ne 1 -or $remote[0].state -cne 'uploaded' -or
            $remote[0].digest -cne "sha256:$($expected.sha256)" -or
            [long]$remote[0].size -ne [long]$expected.size_bytes) {
            throw "Public release asset '$name' failed digest/size read-back."
        }
    }
}

if ($ExpectedProductId -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$' -or
    $LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
    $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
    $BuyerAuthenticodePin -cnotmatch '^[0-9a-f]{64}$' -or
    $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Expected product identity or trust fingerprints are not canonical.'
}
if (-not $FixtureOnly -and $ExpectedProductId -ceq '00000000000000000000000000000001') {
    throw 'Reserved fixture Product ID cannot enter production buyer publication.'
}
if (-not $FixtureOnly -and $Mode -ne 'Validate') {
    throw 'Production buyer transport is HOLD; trusted private authorization adapter required.'
}
if ($FixtureOnly) {
    $httpCommand = Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue
    if ($ExpectedProductId -cne '00000000000000000000000000000001' -or
        $ApiRoot -cne 'https://api.github.test' -or
        $null -eq $httpCommand -or $httpCommand.CommandType -ne 'Function') {
        throw 'Fixture-only paths require the reserved Product ID, fake API origin, and mocked HTTP transport.'
    }
}
if (-not (Test-Path -LiteralPath $StageDirectory)) { New-Item -ItemType Directory -Path $StageDirectory -ErrorAction Stop | Out-Null }
$stageRoot = Assert-RegularDirectory $StageDirectory 'Buyer publication staging path'
if ($Mode -eq 'Prepare') {
    if (@(Get-ChildItem -LiteralPath $stageRoot -Force).Count -ne 0) { throw 'Buyer publication staging must be empty before preparation.' }
    Prepare-PrivateArchive $stageRoot
}
if ($Mode -in @('Validate', 'Publish')) {
    $archivePath = Assert-RegularDirectory (Join-Path $stageRoot 'archive') 'Private archive staging path'
    $buyerPath = Assert-RegularDirectory (Join-Path $stageRoot 'buyer') 'Buyer package staging path'
    $archiveFiles = @(Get-ChildItem -LiteralPath $archivePath -File -Force)
    if ($archiveFiles.Count -ne 3 -or @(Get-ChildItem -LiteralPath $archivePath -Directory -Force).Count -ne 0 -or
        @(Get-ChildItem -LiteralPath $buyerPath -Directory -Force).Count -ne 0 -or
        @($archiveFiles | Where-Object Name -cnotin @('archive-index.json', 'archive-index.sig.json')).Count -ne 1 -or
        @(Get-ChildItem -LiteralPath $stageRoot -File -Force).Count -gt 0 -or
        @($archiveFiles | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0 -or
        @(Get-ChildItem -LiteralPath $buyerPath -File -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0 -or
        @(Get-ChildItem -LiteralPath $stageRoot -Directory -Force | Where-Object Name -cnotin @('archive', 'buyer', 'verify-payload')).Count -gt 0) {
        throw 'Staged buyer publication may contain only the signed index, buyer bundle, and extracted buyer files.'
    }
    $indexPath = Join-Path $archivePath 'archive-index.json'
    $signaturePath = Join-Path $archivePath 'archive-index.sig.json'
    if ((Get-Item -LiteralPath $indexPath).Length -gt 1048576 -or
        (Get-Item -LiteralPath $signaturePath).Length -gt 16384) {
        throw 'Staged private archive index assets exceed their supported size.'
    }
    $bundleFiles = @($archiveFiles | Where-Object { $_.Name -cne 'archive-index.json' -and $_.Name -cne 'archive-index.sig.json' })
    $archiveLocks = [Collections.Generic.List[IO.FileStream]]::new()
    $buyerLocks = [Collections.Generic.List[IO.FileStream]]::new()
    try {
    # Deny write/delete to the index, detached signature and bundle across
    # parse, signature verification, extraction and final archive readback.
    foreach ($file in $archiveFiles) {
        $archiveLocks.Add([IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    }
    try { $index = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Staged private archive index is not valid JSON.' }
    $bundles = Assert-CanonicalIndex $index
    Verify-IndexSignature $indexPath $signaturePath $index
    if ($bundleFiles.Count -ne 1 -or $bundleFiles[0].Name -cne $bundles.Buyer.name) {
        throw 'Staged archive contains bytes outside the signed buyer bundle.'
    }
    $zipInfo = Expand-BuyerBundle $bundleFiles[0].FullName $index $bundles.Buyer $buyerPath
    foreach ($record in @($bundles.Buyer.files)) {
        $buyerLocks.Add((Open-PinnedBuyerFile (Join-Path $buyerPath $record.name) $record))
    }
    $validated = Assert-BuyerPayload $index $buyerPath $zipInfo.ZipName
    if ($Mode -eq 'Publish') {
        Assert-PrivateArchiveInventory -Index $index -Bundles $bundles -IndexPath $indexPath -SignaturePath $signaturePath
        $publicDirectory = Join-Path $stageRoot ('public-buyer-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $publicDirectory -ErrorAction Stop | Out-Null
        try {
            # Signed archive inventory remains the reference, even if a
            # local source file changes after earlier payload validation.
            $publicProjection = New-PublicBuyerProjection $validated $buyerPath $publicDirectory @($bundles.Buyer.files)
            $locks = [Collections.Generic.List[IO.FileStream]]::new()
            try {
                foreach ($record in $publicProjection.Records) {
                    $locks.Add((Open-PinnedBuyerFile (Join-Path $publicDirectory $record.name) $record))
                }
                Invoke-Publication $publicProjection
            } finally { foreach ($lock in $locks) { $lock.Dispose() } }
        } finally {
            Remove-Item -LiteralPath $publicDirectory -Recurse -Force -ErrorAction Stop
        }
    }
    else { Write-Output "Buyer candidate validated locally for Product ID $($index.product_id) version $($index.version); no network mutation performed." }
    } finally {
        foreach ($lock in $buyerLocks) { $lock.Dispose() }
        foreach ($lock in $archiveLocks) { $lock.Dispose() }
    }
}
