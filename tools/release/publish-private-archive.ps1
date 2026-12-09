param(
    [Parameter(Mandatory = $true)][string]$ArchiveDirectory,
    [string]$Repository = 'Snidget-lab/private-releases',
    [Parameter(Mandatory = $true)][string]$BuyerRepository,
    [Parameter(Mandatory = $true)][string]$BuyerReleaseUrl,
    [Parameter(Mandatory = $true)][string]$LicenseKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$BuyerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$SellerArtifactKeyFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdateKeyringFingerprint,
    [Parameter(Mandatory = $true)][string]$UpdateManifestKeyId,
    [string]$UpdatePublicKeyring = $env:HEAT3_UPDATE_PUBLIC_KEYRING,
    [string]$UpdateManifestSignerPath = $(if ($env:HEAT3_UPDATE_MANIFEST_SIGNER) { $env:HEAT3_UPDATE_MANIFEST_SIGNER } else { Join-Path $PSScriptRoot 'heat3-update-manifest\target\debug\heat3-update-manifest.exe' }),
    [string]$ApiRoot = 'https://api.github.com',
    [switch]$LocalValidationOnly
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($BuyerRepository -cnotmatch '^Snidget-lab/[A-Za-z0-9._-]{1,100}\z' -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Private archive must be signed for a separate buyer-only repository and canonical release URL.'
}
$allowedUrlRules = "github.com|/$BuyerRepository/releases/"

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-StreamSha256([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToHexString($sha.ComputeHash($Stream)).ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Read-ZipEntryText([IO.Compression.ZipArchiveEntry]$Entry) {
    $stream = $Entry.Open()
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
}

function Assert-ProfileProvenance([object]$Provenance, [string]$Profile, [string]$Version,
    [object]$Index, [string]$ExpectedArtifactFingerprint, [string]$ExpectedLicenseKeyringFingerprint,
    [string]$ExpectedUpdateKeyringFingerprint, [string]$ExpectedUpdateManifestKeyId) {
    if ($Provenance.schema_version -ne 7 -or
        $Provenance.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $Provenance.application -cne $Profile -or
        $Provenance.product_profile -cne $Profile -or
        $Provenance.source_commit -cne $Index.source_commit -or
        $Provenance.source_ref -cne 'refs/heads/main' -or
        $Provenance.source_run_id -cne $Index.source_run_id -or
        $Provenance.source_run_attempt -cne $Index.source_run_attempt -or
        $Provenance.source_artifact_id -cne $Index.source_artifact_id -or
        $Provenance.source_artifact_digest -cne $Index.source_artifact_digest -or
        $Provenance.coordinator_repository -cne $Index.coordinator_repository -or
        $Provenance.coordinator_commit -cne $Index.coordinator_commit -or
        $Provenance.candidate_index_sha256 -cne $Index.candidate_index_sha256 -or
        $Provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $Provenance.fixture_only -ne $false -or
        $Provenance.package_version -cne $Version -or
        $Provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $Provenance.artifact_public_keys_fingerprint -cne $ExpectedArtifactFingerprint) {
        throw "$Profile bundle provenance does not match the exact protected-main production build."
    }
    if ($Profile -ceq 'buyer') {
        if ($Provenance.product_id -cne $Index.product_id -or
            $Provenance.offline_public_keyring_fingerprint -cne $ExpectedLicenseKeyringFingerprint -or
            $Provenance.update_manifest -cne 'update-manifest-v1.json' -or
            $Provenance.update_manifest_keyring_fingerprint -cne $ExpectedUpdateKeyringFingerprint -or
            $Provenance.update_manifest_key_id -cne $ExpectedUpdateManifestKeyId) {
            throw 'Buyer bundle provenance does not match the approved product, license, and update trust inputs.'
        }
    } elseif ($null -ne $Provenance.product_id -or $null -ne $Provenance.offline_public_keyring_fingerprint -or
        $null -ne $Provenance.update_manifest -or $null -ne $Provenance.update_manifest_keyring_fingerprint -or
        $null -ne $Provenance.update_manifest_key_id) {
        throw 'Seller bundle provenance claims buyer-only product or update-feed identity.'
    }
}

function Get-ExpectedProfileFiles([string]$Profile, [string]$Version, [object[]]$Files) {
    $prefix = if ($Profile -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $expectedMsi = "$prefix-$Version.msi"
    $msi = @($Files | Where-Object name -CEQ $expectedMsi)
    $zip = @($Files | Where-Object { $_.name -cmatch "^$([regex]::Escape($prefix))-$([regex]::Escape($Version))-[0-9]{8}\.zip$" })
    $provenance = @($Files | Where-Object name -CEQ 'release-provenance.json')
    $manifest = @($Files | Where-Object name -CEQ 'update-manifest-v1.json')
    $sums = @($Files | Where-Object name -CEQ 'SHA256SUMS')
    if ($msi.Count -ne 1 -or $zip.Count -ne 1 -or $provenance.Count -ne 1 -or $sums.Count -gt 1 -or
        ($Profile -ceq 'buyer' -and $manifest.Count -ne 1) -or
        ($Profile -ceq 'seller' -and $manifest.Count -ne 0)) {
        throw "$Profile bundle file inventory does not match its versioned allowlist."
    }
    $allowed = @($expectedMsi, $zip[0].name, 'release-provenance.json', 'SHA256SUMS')
    if ($Profile -ceq 'buyer') { $allowed += 'update-manifest-v1.json' }
    if (@($Files | Where-Object { $_.name -cnotin $allowed }).Count -gt 0) {
        throw "$Profile bundle contains an unapproved or cross-profile filename."
    }
    return $allowed | Where-Object { $_ -in @($Files.name) }
}

function Assert-PrivateArchiveBundle([string]$Root, [object]$Index, [object]$Bundle,
    [string]$Profile, [string]$Version, [string]$ExpectedArtifactFingerprint) {
    if ($Bundle.product_profile -cne $Profile -or $Bundle.name -notmatch '^[A-Za-z0-9._-]+\.zip$' -or
        $Bundle.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$Bundle.size_bytes -le 0 -or
        $Bundle.provenance_sha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw "$Profile bundle index metadata is invalid."
    }
    $archivePath = Join-Path $Root $Bundle.name
    if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) { throw "$Profile bundle file is missing." }
    $archiveFile = Get-Item -LiteralPath $archivePath -Force
    if (($archiveFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $archiveFile.Length -ne [long]$Bundle.size_bytes -or (Get-FileSha256 $archivePath) -cne $Bundle.sha256) {
        throw "$Profile bundle bytes differ from the archive index."
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
        $entries = @($zip.Entries)
        $expectedFiles = @($Bundle.files)
        if ($entries.Count -ne $expectedFiles.Count -or $entries.Count -lt 3) {
            throw "$Profile ZIP entry count differs from the private archive index."
        }
        $entryMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach ($entry in $entries) {
            if ([string]::IsNullOrWhiteSpace($entry.FullName) -or $entry.FullName -match '[\\/:]' -or
                $entry.FullName -match '(^|\.)\.($|\.)' -or $entryMap.ContainsKey($entry.FullName)) {
                throw "$Profile ZIP contains a nested, traversal, or duplicate entry."
            }
            $entryMap[$entry.FullName] = $entry
        }
        $fileMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach ($file in $expectedFiles) {
            if ($file.name -isnot [string] -or $file.name -match '[\\/:\x00-\x1f]' -or
                $file.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$file.size_bytes -le 0 -or
                $fileMap.ContainsKey($file.name)) {
                throw "$Profile archive index contains an invalid file record."
            }
            $fileMap[$file.name] = $file
        }
        $allowlist = @(Get-ExpectedProfileFiles -Profile $Profile -Version $Version -Files $expectedFiles)
        if ($allowlist.Count -ne $expectedFiles.Count) { throw "$Profile archive index contains duplicate or unexpected files." }
        $provenanceEntry = $null
        $hashes = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($entryName in $entryMap.Keys) {
            if (-not $fileMap.ContainsKey($entryName)) { throw "$Profile ZIP contains an entry absent from its index." }
            $entry = $entryMap[$entryName]
            $record = $fileMap[$entryName]
            if ($entry.Length -ne [long]$record.size_bytes) { throw "$Profile ZIP entry '$entryName' has the wrong size." }
            $stream = $entry.Open()
            try { $digest = Get-StreamSha256 $stream }
            finally { $stream.Dispose() }
            if ($digest -cne $record.sha256) { throw "$Profile ZIP entry '$entryName' has the wrong SHA-256." }
            $hashes[$entryName] = $digest
            if ($entryName -ceq 'release-provenance.json') { $provenanceEntry = $entry }
        }
        if (-not $provenanceEntry -or $hashes['release-provenance.json'] -cne $Bundle.provenance_sha256) {
            throw "$Profile bundle provenance digest does not match its index."
        }
        $provenance = Read-ZipEntryText $provenanceEntry | ConvertFrom-Json -ErrorAction Stop
        Assert-ProfileProvenance -Provenance $provenance -Profile $Profile -Version $Version `
            -Index $Index -ExpectedArtifactFingerprint $ExpectedArtifactFingerprint `
            -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
            -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
            -ExpectedUpdateManifestKeyId $UpdateManifestKeyId

        if ($fileMap.ContainsKey('SHA256SUMS')) {
            $sumsEntry = $entryMap['SHA256SUMS']
            $sumsText = Read-ZipEntryText $sumsEntry
            $sums = @($sumsText -split "`r?`n" | Where-Object { $_ -ne '' })
            $expectedSumLines = @($fileMap.Keys | Where-Object { $_ -cne 'SHA256SUMS' } | Sort-Object |
                ForEach-Object { "$($hashes[$_]) *$_" })
            if ($sums.Count -ne $expectedSumLines.Count -or ($sums -join "`n") -cne ($expectedSumLines -join "`n")) {
                throw "$Profile ZIP SHA256SUMS does not match its entries."
            }
        }
        return [pscustomobject]@{ Path = $archivePath; Name = $Bundle.name; Sha256 = $Bundle.sha256; Size = $Bundle.size_bytes }
    } finally { $zip.Dispose() }
}

function Assert-ArchiveInput([string]$Directory) {
    if ($Repository -cne 'Snidget-lab/private-releases') { throw 'Private archive writes are limited to Snidget-lab/private-releases.' }
    if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
        throw 'Approved public key fingerprints and update key ID must use canonical formats.'
    }
    $directoryItem = Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (-not $directoryItem.PSIsContainer -or ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Private archive input must be a real directory, not a file or link.'
    }
    $root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Directory -ErrorAction Stop).Path)
    $entries = @(Get-ChildItem -LiteralPath $root -Force)
    if (@($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }).Count -gt 0) {
        throw 'Private archive input must be flat and contain no links or directories.'
    }
    $indexFiles = @($entries | Where-Object Name -CEQ 'archive-index.json')
    $signatureFiles = @($entries | Where-Object Name -CEQ 'archive-index.sig.json')
    if ($indexFiles.Count -ne 1 -or $signatureFiles.Count -ne 1 -or $entries.Count -ne 4) {
        throw 'Private archive input must contain a signed index and exactly two bundles.'
    }
    try { $index = Get-Content -LiteralPath $indexFiles[0].FullName -Raw | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Private archive index is not valid JSON.' }
    if ([string]::IsNullOrWhiteSpace($UpdatePublicKeyring) -or
        -not (Test-Path -LiteralPath $UpdateManifestSignerPath -PathType Leaf)) {
        throw 'The approved update-manifest public keyring and verifier are required for the private archive index.'
    }
    & $UpdateManifestSignerPath verify-archive-index `
        --index $indexFiles[0].FullName `
        --signature $signatureFiles[0].FullName `
        --product-id ([string]$index.product_id) `
        --version ([string]$index.version) `
        --keyring $UpdatePublicKeyring `
        --keyring-fingerprint $UpdateKeyringFingerprint `
        --primary-key-id $UpdateManifestKeyId `
        --allowed-url-rules $allowedUrlRules
    if ($LASTEXITCODE -ne 0) { throw 'Private archive index signature verification failed.' }
    if ($index.schema_version -ne 4 -or $index.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $index.source_ref -cne 'refs/heads/main' -or $index.source_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $index.coordinator_repository -cne 'Snidget-lab/releases' -or
        $index.coordinator_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $index.buyer_repository -cne $BuyerRepository -or
        $index.buyer_release_url -cne $BuyerReleaseUrl -or
        $index.candidate_index_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $index.product_id -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$' -or
        $index.version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $index.seller_version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $index.source_run_id -cnotmatch '^[1-9][0-9]{0,18}$' -or
        $index.source_run_attempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
        $index.source_artifact_id -cnotmatch '^[1-9][0-9]{0,18}$' -or
        $index.source_artifact_digest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        @($index.bundles).Count -ne 2) {
        throw 'Private archive index has an invalid source, product, version, run, or bundle inventory.'
    }
    if ($index.license_keyring_fingerprint -cne $LicenseKeyringFingerprint -or
        $index.buyer_artifact_key_fingerprint -cne $BuyerArtifactKeyFingerprint -or
        $index.seller_artifact_key_fingerprint -cne $SellerArtifactKeyFingerprint -or
        $index.update_keyring_fingerprint -cne $UpdateKeyringFingerprint -or
        $index.update_manifest_key_id -cne $UpdateManifestKeyId) {
        throw 'Private archive index does not match the independently approved trust fingerprints.'
    }
    $expectedTag = "heat3-$($index.product_id)-v$($index.version)-lm-v$($index.seller_version)-$($index.source_commit.Substring(0, 12))-r$($index.source_run_id)"
    if ($index.archive_release_tag -cne $expectedTag) { throw 'Private archive release tag does not match its exact source identity.' }
    $buyers = @($index.bundles | Where-Object product_profile -CEQ 'buyer')
    $sellers = @($index.bundles | Where-Object product_profile -CEQ 'seller')
    if ($buyers.Count -ne 1 -or $sellers.Count -ne 1) { throw 'Private archive index must contain exactly one buyer and one seller bundle.' }
    if (@($entries | Where-Object { $_.Name -cnotin @('archive-index.json', 'archive-index.sig.json', $buyers[0].name, $sellers[0].name) }).Count -gt 0) {
        throw 'Private archive input contains an unexpected file.'
    }
    $buyer = Assert-PrivateArchiveBundle -Root $root -Index $index -Bundle $buyers[0] `
        -Profile 'buyer' -Version $index.version -ExpectedArtifactFingerprint $BuyerArtifactKeyFingerprint
    $seller = Assert-PrivateArchiveBundle -Root $root -Index $index -Bundle $sellers[0] `
        -Profile 'seller' -Version $index.seller_version -ExpectedArtifactFingerprint $SellerArtifactKeyFingerprint
    return [pscustomobject]@{
        Root = $root
        Index = $index
        Assets = @($buyer, $seller, [pscustomobject]@{
            Path = $indexFiles[0].FullName
            Name = 'archive-index.json'
            Sha256 = Get-FileSha256 $indexFiles[0].FullName
            Size = (Get-Item -LiteralPath $indexFiles[0].FullName).Length
        }, [pscustomobject]@{
            Path = $signatureFiles[0].FullName
            Name = 'archive-index.sig.json'
            Sha256 = Get-FileSha256 $signatureFiles[0].FullName
            Size = (Get-Item -LiteralPath $signatureFiles[0].FullName).Length
        })
    }
}

$archive = Assert-ArchiveInput -Directory $ArchiveDirectory
if ($LocalValidationOnly) {
    Write-Output 'Private archive handoff validated; no network request performed.'
    return
}
if ([string]::IsNullOrWhiteSpace($env:HEAT3_PRIVATE_ARCHIVE_TOKEN)) {
    throw 'A repository-scoped GitHub App token is required for the private archive write.'
}
$api = [uri]$ApiRoot
if ($api.Scheme -cne 'https' -or $api.Host -cne 'api.github.com' -or $api.UserInfo -or $api.Port -ne 443 -or $api.Query -or $api.Fragment) {
    throw 'Private archive transport is limited to the canonical GitHub API origin.'
}
$headers = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
    Authorization = "Bearer $env:HEAT3_PRIVATE_ARCHIVE_TOKEN"
}
function Invoke-ArchiveApi([string]$Method, [string]$Path, [object]$Body, [int[]]$ExpectedStatus) {
    $request = @{ Method = $Method; Uri = "$($api.AbsoluteUri.TrimEnd('/'))/$Path"; Headers = $headers
        TimeoutSec = 60; MaximumRedirection = 0; SkipHttpErrorCheck = $true }
    if ($null -ne $Body) { $request.ContentType = 'application/json; charset=utf-8'; $request.Body = $Body | ConvertTo-Json -Depth 8 -Compress }
    try { $response = Invoke-WebRequest @request }
    catch { throw 'Private archive API transport failed; response details were withheld.' }
    $status = [int]$response.StatusCode
    if ($status -notin $ExpectedStatus) { throw "Private archive API request failed with HTTP $status; response details were withheld." }
    $data = $null
    if (-not [string]::IsNullOrWhiteSpace([string]$response.Content)) {
        try { $data = $response.Content | ConvertFrom-Json } catch { throw 'Private archive API returned invalid JSON.' }
    }
    return [pscustomobject]@{ Status = $status; Data = $data }
}

function Assert-PrivateArchiveRepository([object]$State, [object]$BranchState) {
    if ($State.full_name -cne 'Snidget-lab/private-releases' -or $State.private -ne $true -or
        $State.archived -eq $true -or $State.default_branch -cne 'main') {
        throw 'Private archive destination is unavailable or does not meet its private staging repository contract.'
    }
    if ($BranchState.name -cne 'main' -or $BranchState.protected -ne $true) {
        throw 'Private archive main must be protected by active branch protection or rulesets.'
    }
}
$repositoryState = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository" -Body $null -ExpectedStatus @(200)).Data
$branchState = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository/branches/main" -Body $null -ExpectedStatus @(200)).Data
Assert-PrivateArchiveRepository -State $repositoryState -BranchState $branchState
$tag = [string]$archive.Index.archive_release_tag
$tagPath = [uri]::EscapeDataString($tag)
$lookup = Invoke-ArchiveApi -Method GET -Path "repos/$Repository/releases/tags/$tagPath" -Body $null -ExpectedStatus @(200, 404)
if ($lookup.Status -eq 200) {
    $release = $lookup.Data
    if ($release.tag_name -cne $tag -or $release.draft -ne $true -or $release.prerelease -ne $true -or
        $release.target_commitish -cne 'main') {
        throw 'An existing private archive release is not the matching unpublished main-targeted draft.'
    }
} else {
    $ref = Invoke-ArchiveApi -Method GET -Path "repos/$Repository/git/ref/tags/$tagPath" -Body $null -ExpectedStatus @(200, 404)
    if ($ref.Status -eq 200) { throw 'The private archive tag exists without its resumable draft release.' }
    $body = [ordered]@{
        tag_name = $tag
        target_commitish = 'main'
        name = "HEAT3 private staging $($archive.Index.version) / $($archive.Index.source_commit.Substring(0, 12))"
        body = "Unpublished buyer and seller staging bundles. Source commit: $($archive.Index.source_commit). Run: $($archive.Index.source_run_id)."
        draft = $true
        prerelease = $true
    }
    $release = (Invoke-ArchiveApi -Method POST -Path "repos/$Repository/releases" -Body $body -ExpectedStatus @(201)).Data
    if ($release.tag_name -cne $tag -or $release.target_commitish -cne 'main' -or
        $release.draft -ne $true -or $release.prerelease -ne $true) {
        throw 'GitHub did not create the expected private draft release.'
    }
}

$remoteAssets = @($release.assets)
$expectedByName = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
foreach ($asset in $archive.Assets) { $expectedByName[$asset.Name] = $asset }
$remoteNameSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($remote in $remoteAssets) {
    if (-not $remoteNameSet.Add([string]$remote.name)) { throw 'Private archive draft has duplicate asset names.' }
    if (-not $expectedByName.ContainsKey([string]$remote.name)) { throw 'Private archive draft contains an unexpected asset.' }
    $expected = $expectedByName[[string]$remote.name]
    if ([long]$remote.size -ne [long]$expected.Size -or $remote.digest -cne "sha256:$($expected.Sha256)" -or
        $remote.state -cne 'uploaded') {
        throw 'An existing private archive asset differs from the verified local bundle.'
    }
}

$uploadBase = [string]$release.upload_url -replace '\{\?name,label\}$', ''
if ([string]::IsNullOrWhiteSpace($uploadBase)) { throw 'Private archive release has no upload endpoint.' }
$uploadUri = [uri]$uploadBase
if ($uploadUri.Scheme -cne 'https' -or $uploadUri.Host -cne 'uploads.github.com' -or
    $uploadUri.UserInfo -or $uploadUri.Port -ne 443 -or
    $uploadUri.Query -or $uploadUri.Fragment -or
    [long]$release.id -le 0 -or
    $uploadUri.AbsolutePath -cne "/repos/$Repository/releases/$($release.id)/assets") {
    throw 'Refusing to send the private archive token to a noncanonical upload endpoint.'
}
foreach ($asset in $archive.Assets) {
    $existing = @($remoteAssets | Where-Object Name -CEQ $asset.Name)
    if ($existing.Count -gt 0) { continue }
    $contentType = if ($asset.Name -in @('archive-index.json', 'archive-index.sig.json')) { 'application/json' } else { 'application/zip' }
    $assetUri = [uri]($uploadUri.AbsoluteUri + '?name=' + [uri]::EscapeDataString($asset.Name))
    try {
        $response = Invoke-WebRequest -Method POST -Uri $assetUri -Headers $headers -InFile $asset.Path `
            -ContentType $contentType -TimeoutSec 180 -MaximumRedirection 0 -SkipHttpErrorCheck
    } catch { throw 'Private archive asset upload transport failed; response details were withheld.' }
    if ([int]$response.StatusCode -ne 201) { throw "Private archive asset upload failed with HTTP $([int]$response.StatusCode); response details were withheld." }
}

$verified = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository/releases/$($release.id)" -Body $null -ExpectedStatus @(200)).Data
if ($verified.tag_name -cne $tag -or $verified.target_commitish -cne 'main' -or
    $verified.draft -ne $true -or $verified.prerelease -ne $true) {
    throw 'Private archive draft changed identity or publication state during upload.'
}
$verifiedRepository = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository" -Body $null -ExpectedStatus @(200)).Data
$verifiedBranch = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository/branches/main" -Body $null -ExpectedStatus @(200)).Data
Assert-PrivateArchiveRepository -State $verifiedRepository -BranchState $verifiedBranch
$finalAssets = @($verified.assets)
if ($finalAssets.Count -ne $archive.Assets.Count) { throw 'Private archive remote asset inventory is incomplete or polluted.' }
foreach ($expected in $archive.Assets) {
    $matches = @($finalAssets | Where-Object Name -CEQ $expected.Name)
    if ($matches.Count -ne 1 -or [long]$matches[0].size -ne [long]$expected.Size -or
        [string]::IsNullOrWhiteSpace([string]$matches[0].digest) -or
        $matches[0].digest -cne "sha256:$($expected.Sha256)" -or $matches[0].state -cne 'uploaded') {
        throw 'Private archive remote digest read-back failed.'
    }
}
Write-Output 'Private archive draft verified and remains unpublished.'
 -or
    $BuyerRepository.ToLowerInvariant() -cin @('snidget-lab/releases','snidget-lab/private-releases','snidget-lab/heat-toolkit') -or
    $BuyerReleaseUrl -cne "https://github.com/$BuyerRepository/releases/") {
    throw 'Private archive must be signed for a separate buyer-only repository and canonical release URL.'
}
$allowedUrlRules = "github.com|/$BuyerRepository/releases/"

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-StreamSha256([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToHexString($sha.ComputeHash($Stream)).ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Read-ZipEntryText([IO.Compression.ZipArchiveEntry]$Entry) {
    $stream = $Entry.Open()
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
}

function Assert-ProfileProvenance([object]$Provenance, [string]$Profile, [string]$Version,
    [object]$Index, [string]$ExpectedArtifactFingerprint, [string]$ExpectedLicenseKeyringFingerprint,
    [string]$ExpectedUpdateKeyringFingerprint, [string]$ExpectedUpdateManifestKeyId) {
    if ($Provenance.schema_version -ne 7 -or
        $Provenance.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $Provenance.application -cne $Profile -or
        $Provenance.product_profile -cne $Profile -or
        $Provenance.source_commit -cne $Index.source_commit -or
        $Provenance.source_ref -cne 'refs/heads/main' -or
        $Provenance.source_run_id -cne $Index.source_run_id -or
        $Provenance.source_run_attempt -cne $Index.source_run_attempt -or
        $Provenance.source_artifact_id -cne $Index.source_artifact_id -or
        $Provenance.source_artifact_digest -cne $Index.source_artifact_digest -or
        $Provenance.coordinator_repository -cne $Index.coordinator_repository -or
        $Provenance.coordinator_commit -cne $Index.coordinator_commit -or
        $Provenance.candidate_index_sha256 -cne $Index.candidate_index_sha256 -or
        $Provenance.source_commit_kind -cne 'verified_source_candidate_artifact' -or
        $Provenance.fixture_only -ne $false -or
        $Provenance.package_version -cne $Version -or
        $Provenance.target -cne 'x86_64-pc-windows-msvc' -or
        $Provenance.artifact_public_keys_fingerprint -cne $ExpectedArtifactFingerprint) {
        throw "$Profile bundle provenance does not match the exact protected-main production build."
    }
    if ($Profile -ceq 'buyer') {
        if ($Provenance.product_id -cne $Index.product_id -or
            $Provenance.offline_public_keyring_fingerprint -cne $ExpectedLicenseKeyringFingerprint -or
            $Provenance.update_manifest -cne 'update-manifest-v1.json' -or
            $Provenance.update_manifest_keyring_fingerprint -cne $ExpectedUpdateKeyringFingerprint -or
            $Provenance.update_manifest_key_id -cne $ExpectedUpdateManifestKeyId) {
            throw 'Buyer bundle provenance does not match the approved product, license, and update trust inputs.'
        }
    } elseif ($null -ne $Provenance.product_id -or $null -ne $Provenance.offline_public_keyring_fingerprint -or
        $null -ne $Provenance.update_manifest -or $null -ne $Provenance.update_manifest_keyring_fingerprint -or
        $null -ne $Provenance.update_manifest_key_id) {
        throw 'Seller bundle provenance claims buyer-only product or update-feed identity.'
    }
}

function Get-ExpectedProfileFiles([string]$Profile, [string]$Version, [object[]]$Files) {
    $prefix = if ($Profile -ceq 'buyer') { 'heat3_povorotnik' } else { 'heat-license-manager' }
    $expectedMsi = "$prefix-$Version.msi"
    $msi = @($Files | Where-Object name -CEQ $expectedMsi)
    $zip = @($Files | Where-Object { $_.name -cmatch "^$([regex]::Escape($prefix))-$([regex]::Escape($Version))-[0-9]{8}\.zip$" })
    $provenance = @($Files | Where-Object name -CEQ 'release-provenance.json')
    $manifest = @($Files | Where-Object name -CEQ 'update-manifest-v1.json')
    $sums = @($Files | Where-Object name -CEQ 'SHA256SUMS')
    if ($msi.Count -ne 1 -or $zip.Count -ne 1 -or $provenance.Count -ne 1 -or $sums.Count -gt 1 -or
        ($Profile -ceq 'buyer' -and $manifest.Count -ne 1) -or
        ($Profile -ceq 'seller' -and $manifest.Count -ne 0)) {
        throw "$Profile bundle file inventory does not match its versioned allowlist."
    }
    $allowed = @($expectedMsi, $zip[0].name, 'release-provenance.json', 'SHA256SUMS')
    if ($Profile -ceq 'buyer') { $allowed += 'update-manifest-v1.json' }
    if (@($Files | Where-Object { $_.name -cnotin $allowed }).Count -gt 0) {
        throw "$Profile bundle contains an unapproved or cross-profile filename."
    }
    return $allowed | Where-Object { $_ -in @($Files.name) }
}

function Assert-PrivateArchiveBundle([string]$Root, [object]$Index, [object]$Bundle,
    [string]$Profile, [string]$Version, [string]$ExpectedArtifactFingerprint) {
    if ($Bundle.product_profile -cne $Profile -or $Bundle.name -notmatch '^[A-Za-z0-9._-]+\.zip$' -or
        $Bundle.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$Bundle.size_bytes -le 0 -or
        $Bundle.provenance_sha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw "$Profile bundle index metadata is invalid."
    }
    $archivePath = Join-Path $Root $Bundle.name
    if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) { throw "$Profile bundle file is missing." }
    $archiveFile = Get-Item -LiteralPath $archivePath -Force
    if (($archiveFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $archiveFile.Length -ne [long]$Bundle.size_bytes -or (Get-FileSha256 $archivePath) -cne $Bundle.sha256) {
        throw "$Profile bundle bytes differ from the archive index."
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
        $entries = @($zip.Entries)
        $expectedFiles = @($Bundle.files)
        if ($entries.Count -ne $expectedFiles.Count -or $entries.Count -lt 3) {
            throw "$Profile ZIP entry count differs from the private archive index."
        }
        $entryMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach ($entry in $entries) {
            if ([string]::IsNullOrWhiteSpace($entry.FullName) -or $entry.FullName -match '[\\/:]' -or
                $entry.FullName -match '(^|\.)\.($|\.)' -or $entryMap.ContainsKey($entry.FullName)) {
                throw "$Profile ZIP contains a nested, traversal, or duplicate entry."
            }
            $entryMap[$entry.FullName] = $entry
        }
        $fileMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach ($file in $expectedFiles) {
            if ($file.name -isnot [string] -or $file.name -match '[\\/:\x00-\x1f]' -or
                $file.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$file.size_bytes -le 0 -or
                $fileMap.ContainsKey($file.name)) {
                throw "$Profile archive index contains an invalid file record."
            }
            $fileMap[$file.name] = $file
        }
        $allowlist = @(Get-ExpectedProfileFiles -Profile $Profile -Version $Version -Files $expectedFiles)
        if ($allowlist.Count -ne $expectedFiles.Count) { throw "$Profile archive index contains duplicate or unexpected files." }
        $provenanceEntry = $null
        $hashes = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($entryName in $entryMap.Keys) {
            if (-not $fileMap.ContainsKey($entryName)) { throw "$Profile ZIP contains an entry absent from its index." }
            $entry = $entryMap[$entryName]
            $record = $fileMap[$entryName]
            if ($entry.Length -ne [long]$record.size_bytes) { throw "$Profile ZIP entry '$entryName' has the wrong size." }
            $stream = $entry.Open()
            try { $digest = Get-StreamSha256 $stream }
            finally { $stream.Dispose() }
            if ($digest -cne $record.sha256) { throw "$Profile ZIP entry '$entryName' has the wrong SHA-256." }
            $hashes[$entryName] = $digest
            if ($entryName -ceq 'release-provenance.json') { $provenanceEntry = $entry }
        }
        if (-not $provenanceEntry -or $hashes['release-provenance.json'] -cne $Bundle.provenance_sha256) {
            throw "$Profile bundle provenance digest does not match its index."
        }
        $provenance = Read-ZipEntryText $provenanceEntry | ConvertFrom-Json -ErrorAction Stop
        Assert-ProfileProvenance -Provenance $provenance -Profile $Profile -Version $Version `
            -Index $Index -ExpectedArtifactFingerprint $ExpectedArtifactFingerprint `
            -ExpectedLicenseKeyringFingerprint $LicenseKeyringFingerprint `
            -ExpectedUpdateKeyringFingerprint $UpdateKeyringFingerprint `
            -ExpectedUpdateManifestKeyId $UpdateManifestKeyId

        if ($fileMap.ContainsKey('SHA256SUMS')) {
            $sumsEntry = $entryMap['SHA256SUMS']
            $sumsText = Read-ZipEntryText $sumsEntry
            $sums = @($sumsText -split "`r?`n" | Where-Object { $_ -ne '' })
            $expectedSumLines = @($fileMap.Keys | Where-Object { $_ -cne 'SHA256SUMS' } | Sort-Object |
                ForEach-Object { "$($hashes[$_]) *$_" })
            if ($sums.Count -ne $expectedSumLines.Count -or ($sums -join "`n") -cne ($expectedSumLines -join "`n")) {
                throw "$Profile ZIP SHA256SUMS does not match its entries."
            }
        }
        return [pscustomobject]@{ Path = $archivePath; Name = $Bundle.name; Sha256 = $Bundle.sha256; Size = $Bundle.size_bytes }
    } finally { $zip.Dispose() }
}

function Assert-ArchiveInput([string]$Directory) {
    if ($Repository -cne 'Snidget-lab/private-releases') { throw 'Private archive writes are limited to Snidget-lab/private-releases.' }
    if ($LicenseKeyringFingerprint -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        $BuyerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $SellerArtifactKeyFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $UpdateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$' -or
        $UpdateManifestKeyId -cnotmatch '^[a-z][a-z0-9._-]{0,63}$') {
        throw 'Approved public key fingerprints and update key ID must use canonical formats.'
    }
    $directoryItem = Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (-not $directoryItem.PSIsContainer -or ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Private archive input must be a real directory, not a file or link.'
    }
    $root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Directory -ErrorAction Stop).Path)
    $entries = @(Get-ChildItem -LiteralPath $root -Force)
    if (@($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }).Count -gt 0) {
        throw 'Private archive input must be flat and contain no links or directories.'
    }
    $indexFiles = @($entries | Where-Object Name -CEQ 'archive-index.json')
    $signatureFiles = @($entries | Where-Object Name -CEQ 'archive-index.sig.json')
    if ($indexFiles.Count -ne 1 -or $signatureFiles.Count -ne 1 -or $entries.Count -ne 4) {
        throw 'Private archive input must contain a signed index and exactly two bundles.'
    }
    try { $index = Get-Content -LiteralPath $indexFiles[0].FullName -Raw | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Private archive index is not valid JSON.' }
    if ([string]::IsNullOrWhiteSpace($UpdatePublicKeyring) -or
        -not (Test-Path -LiteralPath $UpdateManifestSignerPath -PathType Leaf)) {
        throw 'The approved update-manifest public keyring and verifier are required for the private archive index.'
    }
    & $UpdateManifestSignerPath verify-archive-index `
        --index $indexFiles[0].FullName `
        --signature $signatureFiles[0].FullName `
        --product-id ([string]$index.product_id) `
        --version ([string]$index.version) `
        --keyring $UpdatePublicKeyring `
        --keyring-fingerprint $UpdateKeyringFingerprint `
        --primary-key-id $UpdateManifestKeyId `
        --allowed-url-rules $allowedUrlRules
    if ($LASTEXITCODE -ne 0) { throw 'Private archive index signature verification failed.' }
    if ($index.schema_version -ne 3 -or $index.source_repository -cne 'Snidget-lab/heat-toolkit' -or
        $index.source_ref -cne 'refs/heads/main' -or $index.source_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $index.coordinator_repository -cne 'Snidget-lab/releases' -or
        $index.coordinator_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $index.candidate_index_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $index.product_id -cnotmatch '^(?!0{32}$)[0-9a-f]{32}$' -or
        $index.version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $index.seller_version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
        $index.source_run_id -cnotmatch '^[1-9][0-9]{0,18}$' -or
        $index.source_run_attempt -cnotmatch '^[1-9][0-9]{0,5}$' -or
        $index.source_artifact_id -cnotmatch '^[1-9][0-9]{0,18}$' -or
        $index.source_artifact_digest -cnotmatch '^sha256:[0-9a-f]{64}$' -or
        @($index.bundles).Count -ne 2) {
        throw 'Private archive index has an invalid source, product, version, run, or bundle inventory.'
    }
    if ($index.license_keyring_fingerprint -cne $LicenseKeyringFingerprint -or
        $index.buyer_artifact_key_fingerprint -cne $BuyerArtifactKeyFingerprint -or
        $index.seller_artifact_key_fingerprint -cne $SellerArtifactKeyFingerprint -or
        $index.update_keyring_fingerprint -cne $UpdateKeyringFingerprint -or
        $index.update_manifest_key_id -cne $UpdateManifestKeyId) {
        throw 'Private archive index does not match the independently approved trust fingerprints.'
    }
    $expectedTag = "heat3-$($index.product_id)-v$($index.version)-lm-v$($index.seller_version)-$($index.source_commit.Substring(0, 12))-r$($index.source_run_id)"
    if ($index.archive_release_tag -cne $expectedTag) { throw 'Private archive release tag does not match its exact source identity.' }
    $buyers = @($index.bundles | Where-Object product_profile -CEQ 'buyer')
    $sellers = @($index.bundles | Where-Object product_profile -CEQ 'seller')
    if ($buyers.Count -ne 1 -or $sellers.Count -ne 1) { throw 'Private archive index must contain exactly one buyer and one seller bundle.' }
    if (@($entries | Where-Object { $_.Name -cnotin @('archive-index.json', 'archive-index.sig.json', $buyers[0].name, $sellers[0].name) }).Count -gt 0) {
        throw 'Private archive input contains an unexpected file.'
    }
    $buyer = Assert-PrivateArchiveBundle -Root $root -Index $index -Bundle $buyers[0] `
        -Profile 'buyer' -Version $index.version -ExpectedArtifactFingerprint $BuyerArtifactKeyFingerprint
    $seller = Assert-PrivateArchiveBundle -Root $root -Index $index -Bundle $sellers[0] `
        -Profile 'seller' -Version $index.seller_version -ExpectedArtifactFingerprint $SellerArtifactKeyFingerprint
    return [pscustomobject]@{
        Root = $root
        Index = $index
        Assets = @($buyer, $seller, [pscustomobject]@{
            Path = $indexFiles[0].FullName
            Name = 'archive-index.json'
            Sha256 = Get-FileSha256 $indexFiles[0].FullName
            Size = (Get-Item -LiteralPath $indexFiles[0].FullName).Length
        }, [pscustomobject]@{
            Path = $signatureFiles[0].FullName
            Name = 'archive-index.sig.json'
            Sha256 = Get-FileSha256 $signatureFiles[0].FullName
            Size = (Get-Item -LiteralPath $signatureFiles[0].FullName).Length
        })
    }
}

$archive = Assert-ArchiveInput -Directory $ArchiveDirectory
if ($LocalValidationOnly) {
    Write-Output 'Private archive handoff validated; no network request performed.'
    return
}
if ([string]::IsNullOrWhiteSpace($env:HEAT3_PRIVATE_ARCHIVE_TOKEN)) {
    throw 'A repository-scoped GitHub App token is required for the private archive write.'
}
$api = [uri]$ApiRoot
if ($api.Scheme -cne 'https' -or $api.Host -cne 'api.github.com' -or $api.UserInfo -or $api.Port -ne 443 -or $api.Query -or $api.Fragment) {
    throw 'Private archive transport is limited to the canonical GitHub API origin.'
}
$headers = @{
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
    Authorization = "Bearer $env:HEAT3_PRIVATE_ARCHIVE_TOKEN"
}
function Invoke-ArchiveApi([string]$Method, [string]$Path, [object]$Body, [int[]]$ExpectedStatus) {
    $request = @{ Method = $Method; Uri = "$($api.AbsoluteUri.TrimEnd('/'))/$Path"; Headers = $headers
        TimeoutSec = 60; MaximumRedirection = 0; SkipHttpErrorCheck = $true }
    if ($null -ne $Body) { $request.ContentType = 'application/json; charset=utf-8'; $request.Body = $Body | ConvertTo-Json -Depth 8 -Compress }
    try { $response = Invoke-WebRequest @request }
    catch { throw 'Private archive API transport failed; response details were withheld.' }
    $status = [int]$response.StatusCode
    if ($status -notin $ExpectedStatus) { throw "Private archive API request failed with HTTP $status; response details were withheld." }
    $data = $null
    if (-not [string]::IsNullOrWhiteSpace([string]$response.Content)) {
        try { $data = $response.Content | ConvertFrom-Json } catch { throw 'Private archive API returned invalid JSON.' }
    }
    return [pscustomobject]@{ Status = $status; Data = $data }
}

function Assert-PrivateArchiveRepository([object]$State, [object]$BranchState) {
    if ($State.full_name -cne 'Snidget-lab/private-releases' -or $State.private -ne $true -or
        $State.archived -eq $true -or $State.default_branch -cne 'main') {
        throw 'Private archive destination is unavailable or does not meet its private staging repository contract.'
    }
    if ($BranchState.name -cne 'main' -or $BranchState.protected -ne $true) {
        throw 'Private archive main must be protected by active branch protection or rulesets.'
    }
}
$repositoryState = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository" -Body $null -ExpectedStatus @(200)).Data
$branchState = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository/branches/main" -Body $null -ExpectedStatus @(200)).Data
Assert-PrivateArchiveRepository -State $repositoryState -BranchState $branchState
$tag = [string]$archive.Index.archive_release_tag
$tagPath = [uri]::EscapeDataString($tag)
$lookup = Invoke-ArchiveApi -Method GET -Path "repos/$Repository/releases/tags/$tagPath" -Body $null -ExpectedStatus @(200, 404)
if ($lookup.Status -eq 200) {
    $release = $lookup.Data
    if ($release.tag_name -cne $tag -or $release.draft -ne $true -or $release.prerelease -ne $true -or
        $release.target_commitish -cne 'main') {
        throw 'An existing private archive release is not the matching unpublished main-targeted draft.'
    }
} else {
    $ref = Invoke-ArchiveApi -Method GET -Path "repos/$Repository/git/ref/tags/$tagPath" -Body $null -ExpectedStatus @(200, 404)
    if ($ref.Status -eq 200) { throw 'The private archive tag exists without its resumable draft release.' }
    $body = [ordered]@{
        tag_name = $tag
        target_commitish = 'main'
        name = "HEAT3 private staging $($archive.Index.version) / $($archive.Index.source_commit.Substring(0, 12))"
        body = "Unpublished buyer and seller staging bundles. Source commit: $($archive.Index.source_commit). Run: $($archive.Index.source_run_id)."
        draft = $true
        prerelease = $true
    }
    $release = (Invoke-ArchiveApi -Method POST -Path "repos/$Repository/releases" -Body $body -ExpectedStatus @(201)).Data
    if ($release.tag_name -cne $tag -or $release.target_commitish -cne 'main' -or
        $release.draft -ne $true -or $release.prerelease -ne $true) {
        throw 'GitHub did not create the expected private draft release.'
    }
}

$remoteAssets = @($release.assets)
$expectedByName = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
foreach ($asset in $archive.Assets) { $expectedByName[$asset.Name] = $asset }
$remoteNameSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($remote in $remoteAssets) {
    if (-not $remoteNameSet.Add([string]$remote.name)) { throw 'Private archive draft has duplicate asset names.' }
    if (-not $expectedByName.ContainsKey([string]$remote.name)) { throw 'Private archive draft contains an unexpected asset.' }
    $expected = $expectedByName[[string]$remote.name]
    if ([long]$remote.size -ne [long]$expected.Size -or $remote.digest -cne "sha256:$($expected.Sha256)" -or
        $remote.state -cne 'uploaded') {
        throw 'An existing private archive asset differs from the verified local bundle.'
    }
}

$uploadBase = [string]$release.upload_url -replace '\{\?name,label\}$', ''
if ([string]::IsNullOrWhiteSpace($uploadBase)) { throw 'Private archive release has no upload endpoint.' }
$uploadUri = [uri]$uploadBase
if ($uploadUri.Scheme -cne 'https' -or $uploadUri.Host -cne 'uploads.github.com' -or
    $uploadUri.UserInfo -or $uploadUri.Port -ne 443 -or
    $uploadUri.Query -or $uploadUri.Fragment -or
    [long]$release.id -le 0 -or
    $uploadUri.AbsolutePath -cne "/repos/$Repository/releases/$($release.id)/assets") {
    throw 'Refusing to send the private archive token to a noncanonical upload endpoint.'
}
foreach ($asset in $archive.Assets) {
    $existing = @($remoteAssets | Where-Object Name -CEQ $asset.Name)
    if ($existing.Count -gt 0) { continue }
    $contentType = if ($asset.Name -in @('archive-index.json', 'archive-index.sig.json')) { 'application/json' } else { 'application/zip' }
    $assetUri = [uri]($uploadUri.AbsoluteUri + '?name=' + [uri]::EscapeDataString($asset.Name))
    try {
        $response = Invoke-WebRequest -Method POST -Uri $assetUri -Headers $headers -InFile $asset.Path `
            -ContentType $contentType -TimeoutSec 180 -MaximumRedirection 0 -SkipHttpErrorCheck
    } catch { throw 'Private archive asset upload transport failed; response details were withheld.' }
    if ([int]$response.StatusCode -ne 201) { throw "Private archive asset upload failed with HTTP $([int]$response.StatusCode); response details were withheld." }
}

$verified = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository/releases/$($release.id)" -Body $null -ExpectedStatus @(200)).Data
if ($verified.tag_name -cne $tag -or $verified.target_commitish -cne 'main' -or
    $verified.draft -ne $true -or $verified.prerelease -ne $true) {
    throw 'Private archive draft changed identity or publication state during upload.'
}
$verifiedRepository = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository" -Body $null -ExpectedStatus @(200)).Data
$verifiedBranch = (Invoke-ArchiveApi -Method GET -Path "repos/$Repository/branches/main" -Body $null -ExpectedStatus @(200)).Data
Assert-PrivateArchiveRepository -State $verifiedRepository -BranchState $verifiedBranch
$finalAssets = @($verified.assets)
if ($finalAssets.Count -ne $archive.Assets.Count) { throw 'Private archive remote asset inventory is incomplete or polluted.' }
foreach ($expected in $archive.Assets) {
    $matches = @($finalAssets | Where-Object Name -CEQ $expected.Name)
    if ($matches.Count -ne 1 -or [long]$matches[0].size -ne [long]$expected.Size -or
        [string]::IsNullOrWhiteSpace([string]$matches[0].digest) -or
        $matches[0].digest -cne "sha256:$($expected.Sha256)" -or $matches[0].state -cne 'uploaded') {
        throw 'Private archive remote digest read-back failed.'
    }
}
Write-Output 'Private archive draft verified and remains unpublished.'
