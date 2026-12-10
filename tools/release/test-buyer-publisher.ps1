param([string]$ComposerHandoffDirectory, [string]$WixRoot = $env:WIX)

$ErrorActionPreference = 'Stop'

$publisher = Join-Path $PSScriptRoot 'publish-buyer-release.ps1'
$signer = Join-Path $PSScriptRoot 'heat3-update-manifest\target\debug\heat3-update-manifest.exe'
$testRoot = Join-Path $env:TEMP ('heat3-buyer-publisher-tests-' + [guid]::NewGuid().ToString('N'))
$productId = '00000000000000000000000000000001'
$version = '2.0.0'
$sellerVersion = '0.1.0'
$sourceSha = '0123456789abcdef0123456789abcdef01234567'
$runId = '987654321'
$updateKeyId = 'heat3-update-1'
$buyerRepository = 'Snidget-lab/releases'
$buyerReleaseUrl = 'https://github.com/Snidget-lab/releases/releases/'
$sourceAttempt = '2'
$sourceArtifactId = '135792468'
$sourceArtifactDigest = 'sha256:' + ('f' * 64)
$coordinatorSha = 'abcdef0123456789abcdef0123456789abcdef01'
$candidateIndexSha = 'a' * 64
$licenseFingerprint = 'sha256:' + ('b' * 64)
$artifactFingerprint = 'c' * 64
$codePin = 'd' * 64
$sellerFingerprint = 'e' * 64
$oldSeed = [Environment]::GetEnvironmentVariable('HEAT3_FIXTURE_UPDATE_SEED', 'Process')
$oldPublicKeyring = [Environment]::GetEnvironmentVariable('HEAT3_UPDATE_PUBLIC_KEYRING', 'Process')
$oldReadToken = [Environment]::GetEnvironmentVariable('HEAT3_PRIVATE_ARCHIVE_READ_TOKEN', 'Process')
$oldWriteToken = [Environment]::GetEnvironmentVariable('HEAT3_PUBLIC_RELEASE_WRITE_TOKEN', 'Process')
$oldInvoke = Get-Item -Path 'Function:\global:Invoke-WebRequest' -ErrorAction SilentlyContinue
$oldStateExists = Test-Path 'Variable:\global:BuyerPublisherMockState'
if ($oldStateExists) { $oldState = $global:BuyerPublisherMockState }

function Get-Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Read-ComposerHandoff([string]$Directory) {
    # This reader belongs only to the fixture harness, never the live publisher.
    if (-not [IO.Path]::IsPathFullyQualified($Directory)) { throw 'Fixture handoff path is not absolute.' }
    $handoff = Get-Item -LiteralPath $Directory -Force
    $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/')
    if (-not $handoff.PSIsContainer -or ($handoff.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $handoff.Name -cne 'composer-handoff' -or
        -not $handoff.Parent.Parent.FullName.TrimEnd('\', '/').Equals($temp, [StringComparison]::OrdinalIgnoreCase) -or
        $handoff.Parent.Name -cnotmatch '^(heat-authorization-tooling-[A-Za-z0-9_-]+|heat3-private-composer-test-[a-f0-9]{32})$' -or
        ($handoff.Parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Fixture handoff is not in an owned temporary fixture directory.'
    }
    $entries = @(Get-ChildItem -LiteralPath $handoff.FullName -Force)
    if ($entries.Count -ne 3 -or @($entries | Where-Object Name -cnotin @('buyer','archive','update-public-keyring.txt')).Count -ne 0 -or
        @($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -ne 0) {
        throw 'Unexpected fixture handoff root inventory.'
    }
    $buyer = Join-Path $handoff.FullName 'buyer'
    $archive = Join-Path $handoff.FullName 'archive'
    foreach ($folder in @($buyer,$archive)) {
        if (-not (Test-Path -LiteralPath $folder -PathType Container) -or
            @(Get-ChildItem -LiteralPath $folder -Force | Where-Object {
                $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
            }).Count -ne 0) { throw 'Fixture handoff payload is not flat and regular.' }
    }
    $indexPath = Join-Path $archive 'archive-index.json'
    $signaturePath = Join-Path $archive 'archive-index.sig.json'
    $keyringPath = Join-Path $handoff.FullName 'update-public-keyring.txt'
    if ((Get-Item -LiteralPath $indexPath).Length -gt 1048576 -or
        (Get-Item -LiteralPath $keyringPath).Length -gt 16384) {
        throw 'Fixture handoff metadata exceeds supported size.'
    }
    $index = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json
    if ($index.product_id -cne '00000000000000000000000000000001' -or
        $index.source_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $index.coordinator_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $index.version -cne '2.0.0' -or $index.seller_version -cne '0.1.0' -or
        $index.source_run_id -cnotmatch '^[1-9][0-9]{0,18}$' -or @($index.bundles).Count -ne 2) {
        throw 'Fixture handoff has an invalid reserved product or lineage.'
    }
    $tag = "heat3-$($index.product_id)-v2.0.0-lm-v0.1.0-$($index.source_commit.Substring(0,12))-r$($index.source_run_id)"
    $buyerBundle = @($index.bundles | Where-Object product_profile -CEQ 'buyer')
    $sellerBundle = @($index.bundles | Where-Object product_profile -CEQ 'seller')
    if ($buyerBundle.Count -ne 1 -or $sellerBundle.Count -ne 1 -or
        $buyerBundle[0].name -cne "$tag-buyer.zip" -or $sellerBundle[0].name -cne "$tag-seller.zip" -or
        $index.archive_release_tag -cne $tag -or @(Get-ChildItem -LiteralPath $archive -Force).Count -ne 4) {
        throw 'Fixture handoff signed archive inventory is invalid.'
    }
    return [pscustomobject]@{
        Buyer = $buyer; ProductId = $index.product_id; Version = $index.version; SourceSha = $index.source_commit; CoordinatorSha = $index.coordinator_commit
        UpdateKeyring = [IO.File]::ReadAllText($keyringPath); UpdateFingerprint = $index.update_keyring_fingerprint
        BundlePath = Join-Path $archive $buyerBundle[0].name
        IndexPath = $indexPath; SignaturePath = $signaturePath; BundleName = $buyerBundle[0].name
        SellerBundleBytes = [IO.File]::ReadAllBytes((Join-Path $archive $sellerBundle[0].name))
        Stage = $null
    }
}

function New-Fixture([string]$Root, [ValidateSet('none','msi-boundary','zip-utf16','sidecar-pem')][string]$Leak = 'none') {
    $stage = Join-Path $Root 'stage'
    $archive = Join-Path $stage 'archive'
    $buyer = Join-Path $stage 'buyer'
    $payload = Join-Path $Root 'payload'
    New-Item -ItemType Directory -Path $archive,$buyer,$payload -Force | Out-Null
    $msiName = "heat3_povorotnik-$version.msi"
    $zipName = "heat3_povorotnik-$version-20261209.zip"
    $msiPath = Join-Path $buyer $msiName
    [IO.File]::WriteAllBytes($msiPath, [Text.Encoding]::UTF8.GetBytes('synthetic signed MSI bytes'))
    [IO.File]::WriteAllText((Join-Path $payload 'heat3_povorotnik.exe'), 'synthetic fixture executable')
    [IO.File]::WriteAllText((Join-Path $payload 'heat3_povorotnik.exe.integrity'), 'synthetic fixture signature sidecar')
    # Deliberately sign and hash contaminated synthetic packages, so rejection
    # proves the disclosure screen rather than a broken signature/checksum.
    if ($Leak -ceq 'msi-boundary') {
        $stream = [IO.File]::OpenWrite($msiPath)
        try {
            $stream.SetLength(1048571)
            $stream.Position = 1048571
            $marker = [Text.Encoding]::ASCII.GetBytes($sourceSha)
            $stream.Write($marker, 0, $marker.Length)
        } finally { $stream.Dispose() }
    } elseif ($Leak -ceq 'zip-utf16') {
        [IO.File]::WriteAllText((Join-Path $payload 'heat3_povorotnik.exe'), 'Snidget-lab/heat-toolkit', [Text.Encoding]::Unicode)
    } elseif ($Leak -ceq 'sidecar-pem') {
        [IO.File]::WriteAllText((Join-Path $payload 'heat3_povorotnik.exe.integrity'), '-----BEGIN PRIVATE KEY----- synthetic marker only')
    }
    $zipPath = Join-Path $buyer $zipName
    Compress-Archive -LiteralPath (Join-Path $payload 'heat3_povorotnik.exe'),(Join-Path $payload 'heat3_povorotnik.exe.integrity') `
        -DestinationPath $zipPath -CompressionLevel Optimal

    $env:HEAT3_FIXTURE_UPDATE_SEED = '43' * 32
    $keyInfo = @(& $signer derive-public-keyring --primary-key-id $updateKeyId --signing-seed-env 'HEAT3_FIXTURE_UPDATE_SEED')
    if ($LASTEXITCODE -ne 0) { throw 'Could not derive the synthetic update keyring.' }
    $keyring = [string](($keyInfo | Where-Object { $_ -like 'PublicKeyring=*' }) -replace '^PublicKeyring=', '')
    $keyringFingerprint = [string](($keyInfo | Where-Object { $_ -like 'Fingerprint=*' }) -replace '^Fingerprint=', '')
    $env:HEAT3_UPDATE_PUBLIC_KEYRING = $keyring
    $manifestPath = Join-Path $buyer 'update-manifest-v1.json'
    & $signer sign --msi $msiPath --manifest $manifestPath --product-id $productId --version $version --repository $buyerRepository `
        --keyring $keyring --keyring-fingerprint $keyringFingerprint --primary-key-id $updateKeyId `
        --allowed-url-rules 'github.com|/Snidget-lab/releases/releases/' --signing-seed-env 'HEAT3_FIXTURE_UPDATE_SEED' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the synthetic buyer update manifest.' }

    $records = foreach ($name in @($msiName, $zipName, 'update-manifest-v1.json')) {
        $path = Join-Path $buyer $name
        [pscustomobject]@{
            name = $name
            sha256 = Get-Hash $path
            size_bytes = (Get-Item -LiteralPath $path).Length
            authenticode = if ($name -like '*.msi') { 'PinnedSelfSigned' }
                elseif ($name -like '*.zip') { 'ContainedSignedExecutable' }
                else { 'Ed25519SignedUpdateManifest' }
        }
    }
    $provenance = [ordered]@{
        schema_version = 7
        source_repository = 'Snidget-lab/heat-toolkit'
        source_commit = $sourceSha
        source_ref = 'refs/heads/main'
        source_run_id = $runId
        source_run_attempt = $sourceAttempt
        source_artifact_id = $sourceArtifactId
        source_artifact_digest = $sourceArtifactDigest
        coordinator_repository = 'Snidget-lab/releases'
        coordinator_commit = $coordinatorSha
        candidate_index_sha256 = $candidateIndexSha
        source_commit_kind = 'verified_source_candidate_artifact'
        fixture_only = $true
        package_version = $version
        application = 'buyer'
        product_profile = 'buyer'
        product_id = $productId
        target = 'x86_64-pc-windows-msvc'
        offline_public_keyring_fingerprint = $licenseFingerprint
        artifact_public_keys_fingerprint = $artifactFingerprint
        update_manifest = 'update-manifest-v1.json'
        update_manifest_key_id = $updateKeyId
        update_manifest_keyring_fingerprint = $keyringFingerprint
        artifacts = @($records)
    }
    $provenancePath = Join-Path $buyer 'release-provenance.json'
    [IO.File]::WriteAllText($provenancePath, ($provenance | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $sumPaths = @($msiPath,$zipPath,$manifestPath,$provenancePath)
    $sumLines = @($sumPaths | ForEach-Object { Get-Item -LiteralPath $_ } | Sort-Object Name |
        ForEach-Object { "$(Get-Hash $_.FullName) *$($_.Name)" })
    [IO.File]::WriteAllText((Join-Path $buyer 'SHA256SUMS'), ($sumLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    $buyerFiles = @(Get-ChildItem -LiteralPath $buyer -File | Sort-Object Name)
    $bundleName = "heat3-$productId-v$version-lm-v$sellerVersion-$($sourceSha.Substring(0,12))-r$runId-buyer.zip"
    $bundlePath = Join-Path $archive $bundleName
    Compress-Archive -LiteralPath @($buyerFiles | ForEach-Object FullName) -DestinationPath $bundlePath -CompressionLevel Optimal
    $bundleFileRecords = @($buyerFiles | ForEach-Object {
        [pscustomobject]@{ name = $_.Name; sha256 = Get-Hash $_.FullName; size_bytes = $_.Length }
    })
    $bundleRecord = [pscustomobject]@{
        product_profile = 'buyer'
        name = $bundleName
        sha256 = Get-Hash $bundlePath
        size_bytes = (Get-Item -LiteralPath $bundlePath).Length
        provenance_sha256 = Get-Hash $provenancePath
        files = $bundleFileRecords
    }
    $sellerBundleName = "heat3-$productId-v$version-lm-v$sellerVersion-$($sourceSha.Substring(0,12))-r$runId-seller.zip"
    $sellerBundleBytes = [Text.Encoding]::UTF8.GetBytes('private seller bundle bytes')
    $sellerBundleHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($sellerBundleBytes)).ToLowerInvariant()
    $index = [ordered]@{
        schema_version = 4
        source_repository = 'Snidget-lab/heat-toolkit'
        source_ref = 'refs/heads/main'
        source_commit = $sourceSha
        source_run_id = $runId
        source_run_attempt = $sourceAttempt
        source_artifact_id = $sourceArtifactId
        source_artifact_digest = $sourceArtifactDigest
        coordinator_repository = 'Snidget-lab/releases'
        coordinator_commit = $coordinatorSha
        buyer_repository = $buyerRepository
        buyer_release_url = $buyerReleaseUrl
        candidate_index_sha256 = $candidateIndexSha
        product_id = $productId
        version = $version
        seller_version = $sellerVersion
        license_keyring_fingerprint = $licenseFingerprint
        buyer_artifact_key_fingerprint = $artifactFingerprint
        seller_artifact_key_fingerprint = $sellerFingerprint
        update_keyring_fingerprint = $keyringFingerprint
        update_manifest_key_id = $updateKeyId
        archive_release_tag = "heat3-$productId-v$version-lm-v$sellerVersion-$($sourceSha.Substring(0,12))-r$runId"
        bundles = @(
            $bundleRecord,
            [pscustomobject]@{
                product_profile = 'seller'; name = $sellerBundleName; sha256 = $sellerBundleHash; size_bytes = $sellerBundleBytes.Length
                provenance_sha256 = ('e' * 64); files = @()
            }
        )
    }
    $indexPath = Join-Path $archive 'archive-index.json'
    [IO.File]::WriteAllText($indexPath, (($index | ConvertTo-Json -Depth 10) + "`n"), [Text.UTF8Encoding]::new($false))
    $signaturePath = Join-Path $archive 'archive-index.sig.json'
    & $signer sign-archive-index --index $indexPath --signature $signaturePath --product-id $productId `
        --version $version --repository $buyerRepository --keyring $keyring --keyring-fingerprint $keyringFingerprint --primary-key-id $updateKeyId `
        --allowed-url-rules 'github.com|/Snidget-lab/releases/releases/' --signing-seed-env 'HEAT3_FIXTURE_UPDATE_SEED' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not sign the synthetic private archive index.' }
    return [pscustomobject]@{
        Stage = $stage; Archive = $archive; Buyer = $buyer; ProductId = $productId; Version = $version; SourceSha = $sourceSha; CoordinatorSha = $coordinatorSha
        UpdateKeyring = $keyring; UpdateFingerprint = $keyringFingerprint; BundlePath = $bundlePath
        IndexPath = $indexPath; SignaturePath = $signaturePath; BundleName = $bundleName; SellerBundleBytes = $sellerBundleBytes
    }
}

function Set-Mock([object]$Fixture, [string]$Scenario) {
    $assetBytes = @{}
    $files = @{
        1 = [IO.File]::ReadAllBytes($Fixture.IndexPath)
        2 = [IO.File]::ReadAllBytes($Fixture.SignaturePath)
        3 = [IO.File]::ReadAllBytes($Fixture.BundlePath)
        4 = $Fixture.SellerBundleBytes
    }
    $assets = foreach ($id in 1..4) {
        $data = $files[$id]
        $name = switch ($id) {
            1 { 'archive-index.json' }
            2 { 'archive-index.sig.json' }
            3 { $Fixture.BundleName }
            4 { $Fixture.BundleName -replace '-buyer\.zip$', '-seller.zip' }
        }
        [pscustomobject]@{ id = $id; name = $name; state = 'uploaded'; size = $data.Length; digest = 'sha256:' + [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)).ToLowerInvariant() }
    }
    $global:BuyerPublisherMockState = [pscustomobject]@{
        Fixture = $Fixture; Scenario = $Scenario; Files = $files; Assets = @($assets)
        Calls = [Collections.Generic.List[object]]::new(); RequestedPrivateAssetIds = [Collections.Generic.List[int]]::new()
        PublicRelease = $null; Mutations = 0; Uploads = 0; FailureInjected = $false; PublicBytes = @{}
        MockErrorType = ''; BlockedWrites = 0
    }
    $mock = {
        [CmdletBinding()]
        param([string]$Method,[string]$Uri,[hashtable]$Headers,[string]$Body,[string]$ContentType,
            [string]$InFile,[string]$OutFile,[int]$TimeoutSec,[int]$MaximumRedirection,[switch]$SkipHttpErrorCheck)
        function Get-Response([int]$Status, [object]$Value, [hashtable]$Headers = @{}) {
            $content = if ($null -eq $Value) { '' }
                elseif ($Value -is [string]) { $Value }
                elseif ($Value -is [array]) { ConvertTo-Json -InputObject $Value -Depth 20 -Compress }
                else { ConvertTo-Json -InputObject $Value -Depth 20 -Compress }
            return [pscustomobject]@{
                StatusCode = $Status
                Content = [string]$content
                Headers = $Headers
            }
        }
        $uriValue = [uri]$Uri
        $path = $uriValue.AbsolutePath
        $auth = if ($Headers) { [string]$Headers.Authorization } else { '' }
        $global:BuyerPublisherMockState.Calls.Add([pscustomobject]@{ Method = $Method; Host = $uriValue.Host; Path = $path; Authorization = $auth; Body = $Body })
        if ($path -match '^/repos/Snidget-lab/releases(?:$|/)' -or $uriValue.Host -ceq 'uploads.github.test') {
            if ($env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN -or $env:HEAT3_FIXTURE_UPDATE_SEED -or
                $auth -cne 'Bearer fixture-write-token') {
                throw 'Public fixture HTTP received private capability or wrong writer token.'
            }
        }

        try {
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/heat-toolkit') {
            return (Get-Response 200 ([pscustomobject]@{ full_name='Snidget-lab/heat-toolkit'; private=$true; archived=$false; default_branch='main' }))
        }
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/heat-toolkit/releases/9001') {
            if ($global:BuyerPublisherMockState.Scenario -ceq 'try-change-verified-buyer') {
                $fixture = $global:BuyerPublisherMockState.Fixture
                $file = Join-Path $fixture.Stage "buyer/heat3_povorotnik-$($fixture.Version).msi"
                try { [IO.File]::AppendAllText($file, 'synthetic concurrent write') }
                catch [IO.IOException] { $global:BuyerPublisherMockState.BlockedWrites++ }
                if ($global:BuyerPublisherMockState.BlockedWrites -ne 1) {
                    throw 'Verified buyer file did not deny concurrent writing.'
                }
            }
            $target = $global:BuyerPublisherMockState.Fixture.SourceSha
            if ($global:BuyerPublisherMockState.Scenario -ceq 'wrong-private-target') { $target = 'f' * 40 }
            $release = [pscustomobject]@{ id='9001'; tag_name=$global:BuyerPublisherMockState.Fixture.IndexTag; target_commitish=$target; draft=$true; prerelease=$true; assets=$global:BuyerPublisherMockState.Assets }
            return (Get-Response 200 $release)
        }
        if ($Method -ceq 'GET' -and $path -match '^/repos/Snidget-lab/heat-toolkit/releases/assets/(\d+)$') {
            $id = [int]$Matches[1]
            $global:BuyerPublisherMockState.RequestedPrivateAssetIds.Add($id)
            if ($id -eq 4) { throw 'Publisher attempted to download seller bytes.' }
            if ($OutFile) { [IO.File]::WriteAllText($OutFile, 'temporary redirect response') }
            $redirectLocation = 'https://release-assets.githubusercontent.com/fixture/' + $id.ToString() + '?signature=synthetic'
            return (Get-Response -Status 302 -Value $null -Headers @{ Location = $redirectLocation })
        }
        if ($Method -ceq 'GET' -and $uriValue.Host -ceq 'release-assets.githubusercontent.com') {
            $id = [int]([regex]::Match($path, '/fixture/(\d+)$').Groups[1].Value)
            if ($auth) { throw 'Private archive token was forwarded to a release CDN redirect.' }
            if ($id -eq 4) { throw 'Publisher requested seller bundle bytes.' }
            $fixtureBytes = $global:BuyerPublisherMockState.Files[$id]
            if ($null -eq $fixtureBytes) { throw "Missing fixture bytes for redirected asset id $id from path '$path'." }
            [IO.File]::WriteAllBytes($OutFile, $fixtureBytes)
            return (Get-Response 200 $null)
        }
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/releases') {
            return (Get-Response 200 ([pscustomobject]@{ full_name='Snidget-lab/releases'; private=$false; archived=$false; default_branch='main' }))
        }
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/releases/branches' -and $uriValue.Query -match 'per_page=100') {
            return (Get-Response 200 @([pscustomobject]@{ name='main' }))
        }
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/releases/branches/main') {
            $head = $global:BuyerPublisherMockState.Fixture.CoordinatorSha
            if ($global:BuyerPublisherMockState.Scenario -ceq 'coordinator-main-moved') { $head = 'f' * 40 }
            return (Get-Response 200 ([pscustomobject]@{ name='main'; commit=[pscustomobject]@{ sha=$head } }))
        }
        if ($Method -ceq 'GET' -and $path -match '/releases/tags/') {
            if ($global:BuyerPublisherMockState.PublicRelease) { return (Get-Response 200 $global:BuyerPublisherMockState.PublicRelease) }
            return (Get-Response 404 ([pscustomobject]@{ message='Not Found' }))
        }
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/releases/releases' -and
            $uriValue.Query -match 'per_page=100') {
            if ($global:BuyerPublisherMockState.Scenario -ceq 'higher-version' -or
                ($global:BuyerPublisherMockState.Scenario -ceq 'higher-before-promotion' -and $global:BuyerPublisherMockState.Uploads -eq 5)) {
                $id = $global:BuyerPublisherMockState.Fixture.ProductId
                return (Get-Response 200 @([pscustomobject]@{ tag_name="$id-v2.0.1"; draft=$false; prerelease=$false }))
            }
            if ($global:BuyerPublisherMockState.Scenario -ceq 'invalid-release-inventory') {
                return (Get-Response 200 ([pscustomobject]@{ invalid = $true }))
            }
            return (Get-Response 200 '[]')
        }
        if ($Method -ceq 'GET' -and $path -match '/git/ref/tags/') {
            $state = $global:BuyerPublisherMockState
            if ($state.PublicRelease -and (-not $state.PublicRelease.draft -or
                ($state.Scenario -ceq 'wrong-tag-before-promotion' -and $state.Uploads -eq 5))) {
                $sha = $state.PublicRelease.target_commitish
                if ($state.Scenario -in @('wrong-tag-before-promotion','wrong-published-tag')) { $sha = 'f' * 40 }
                return (Get-Response 200 ([pscustomobject]@{
                    ref = "refs/tags/$($state.PublicRelease.tag_name)"
                    object = [pscustomobject]@{ type='commit'; sha=$sha }
                }))
            }
            return (Get-Response 404 ([pscustomobject]@{ message='Not Found' }))
        }
        if ($Method -ceq 'POST' -and $uriValue.Host -ceq 'api.github.test' -and $path -ceq '/repos/Snidget-lab/releases/releases') {
            $request = $Body | ConvertFrom-Json
            $global:BuyerPublisherMockState.PublicRelease = [pscustomobject]@{
                id = 700; tag_name=$request.tag_name; target_commitish=$request.target_commitish; name=$request.name; body=$request.body
                draft=$request.draft; prerelease=$request.prerelease; assets=@(); make_latest=$request.make_latest
            }
            $global:BuyerPublisherMockState.Mutations++
            return (Get-Response 201 $global:BuyerPublisherMockState.PublicRelease)
        }
        if ($Method -ceq 'POST' -and $uriValue.Host -ceq 'uploads.github.test') {
            if ($global:BuyerPublisherMockState.Scenario -ceq 'upload-failure-once' -and
                $global:BuyerPublisherMockState.Uploads -eq 2 -and -not $global:BuyerPublisherMockState.FailureInjected) {
                $global:BuyerPublisherMockState.FailureInjected = $true
                return (Get-Response 500 ([pscustomobject]@{ message='fixture failure' }))
            }
            $name = [uri]::UnescapeDataString([System.Web.HttpUtility]::ParseQueryString($uriValue.Query)['name'])
            if ($global:BuyerPublisherMockState.Scenario -ceq 'try-change-verified-buyer') {
                try { [IO.File]::AppendAllText($InFile, 'synthetic concurrent write') }
                catch [IO.IOException] { $global:BuyerPublisherMockState.BlockedWrites++ }
            }
            $bytes = [IO.File]::ReadAllBytes($InFile)
            $global:BuyerPublisherMockState.PublicBytes[$name] = $bytes
            $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
            $global:BuyerPublisherMockState.PublicRelease.assets += [pscustomobject]@{
                id = 100 + $global:BuyerPublisherMockState.Uploads; name=$name; state='uploaded'; size=$bytes.Length; digest="sha256:$digest"
            }
            $global:BuyerPublisherMockState.Uploads++
            $global:BuyerPublisherMockState.Mutations++
            return (Get-Response 201 ([pscustomobject]@{ state='uploaded' }))
        }
        if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/releases/releases/700') {
            return (Get-Response 200 $global:BuyerPublisherMockState.PublicRelease)
        }
        if ($Method -ceq 'PATCH' -and $path -ceq '/repos/Snidget-lab/releases/releases/700') {
            $request = $Body | ConvertFrom-Json
            $global:BuyerPublisherMockState.PublicRelease.draft = $request.draft
            $global:BuyerPublisherMockState.PublicRelease.prerelease = $request.prerelease
            $global:BuyerPublisherMockState.PublicRelease.make_latest = $request.make_latest
            $global:BuyerPublisherMockState.Mutations++
            return (Get-Response 200 $global:BuyerPublisherMockState.PublicRelease)
        }
        throw 'Unexpected mocked publisher request.'
        } catch {
            $global:BuyerPublisherMockState.MockErrorType = $_.Exception.GetType().Name
            # Only an exception type and the count of synthetic calls are
            # printed by the harness. Never print request or response data.
            throw
        }
    }.GetNewClosure()
    Set-Item -Path 'Function:\global:Invoke-WebRequest' -Value $mock -Force
}

function Invoke-Publisher([object]$Fixture, [string]$Mode, [switch]$FixtureMode) {
    $arguments = @{
        Mode = $Mode; StageDirectory = $Fixture.Stage; ExpectedProductId = $Fixture.ProductId
        LicenseKeyringFingerprint = $licenseFingerprint; BuyerArtifactPublicKeys = '1:11'
        BuyerArtifactKeyFingerprint = $artifactFingerprint; UpdatePublicKeyring = $Fixture.UpdateKeyring
        UpdateKeyringFingerprint = $Fixture.UpdateFingerprint; UpdateManifestKeyId = $updateKeyId
        BuyerRepository = $buyerRepository; BuyerReleaseUrl = $buyerReleaseUrl
        BuyerAuthenticodePin = $codePin; FixtureOnly = $FixtureMode
    }
    if ($Mode -in @('Prepare','Publish')) { $arguments.PrivateArchiveReleaseId = '9001' }
    if ($FixtureMode) { $arguments.ApiRoot = 'https://api.github.test' }
    $previousGithubActions = [Environment]::GetEnvironmentVariable('GITHUB_ACTIONS', 'Process')
    if ($FixtureMode) { $env:GITHUB_ACTIONS = 'true' }
    try { & $publisher @arguments }
    catch {
        if ($FixtureMode -and $global:BuyerPublisherMockState.MockErrorType) {
            Write-Host "Mock transport exception type: $($global:BuyerPublisherMockState.MockErrorType); call count: $($global:BuyerPublisherMockState.Calls.Count)"
        }
        throw
    }
    finally {
        if ($null -eq $previousGithubActions) { Remove-Item Env:GITHUB_ACTIONS -ErrorAction SilentlyContinue }
        else { $env:GITHUB_ACTIONS = $previousGithubActions }
    }
}

try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    if (-not (Test-Path -LiteralPath $signer -PathType Leaf)) {
        & cargo build --manifest-path (Join-Path $PSScriptRoot 'heat3-update-manifest\Cargo.toml') --locked
        if ($LASTEXITCODE -ne 0) { throw 'Could not build the update-manifest test signer.' }
    }
    $ComposerFixture = if ($ComposerHandoffDirectory) { Read-ComposerHandoff $ComposerHandoffDirectory } else { $null }
    $fixture = if ($null -ne $ComposerFixture) { $ComposerFixture } else { New-Fixture $testRoot }
    $index = Get-Content -LiteralPath $fixture.IndexPath -Raw | ConvertFrom-Json
    if ($null -ne $ComposerFixture) {
        if ($fixture.ProductId -cne '00000000000000000000000000000001' -or $index.product_id -cne $fixture.ProductId -or
            $index.version -cne $version -or $index.seller_version -cne $sellerVersion) {
            throw 'Composer handoff is not the reserved local test product.'
        }
        $sourceSha = [string]$index.source_commit
        $runId = [string]$index.source_run_id
        $sourceArtifactId = [string]$index.source_artifact_id
        $sourceArtifactDigest = [string]$index.source_artifact_digest
        $candidateIndexSha = [string]$index.candidate_index_sha256
        $coordinatorSha = [string]$index.coordinator_commit
        $licenseFingerprint = [string]$index.license_keyring_fingerprint
        $artifactFingerprint = [string]$index.buyer_artifact_key_fingerprint
        $updateKeyId = [string]$index.update_manifest_key_id
        $env:HEAT3_UPDATE_PUBLIC_KEYRING = $fixture.UpdateKeyring
    }
    $fixture | Add-Member -NotePropertyName IndexTag -NotePropertyValue $index.archive_release_tag -Force
    $originalHashes = @{}
    foreach ($name in @("heat3_povorotnik-$version.msi","heat3_povorotnik-$version-20261209.zip",'update-manifest-v1.json')) {
        $originalHashes[$name] = Get-Hash (Join-Path $fixture.Buyer $name)
    }
    $originalBundleHash = Get-Hash $fixture.BundlePath
    $originalProvenanceHash = Get-Hash (Join-Path $fixture.Buyer 'release-provenance.json')
    $fixture.Stage = Join-Path $testRoot 'staged-from-private-archive'
    New-Item -ItemType Directory -Path $fixture.Stage | Out-Null
    $env:HEAT3_PRIVATE_ARCHIVE_READ_TOKEN = 'fixture-read-token'
    $env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN = 'fixture-write-token'
    Set-Mock $fixture 'upload-failure-once'
    Invoke-Publisher $fixture Prepare -FixtureMode | Out-Null
    if (($global:BuyerPublisherMockState.RequestedPrivateAssetIds -join ',') -ne '1,2,3') {
        throw 'Private archive preparation did not read exactly the index, signature, and buyer bundle.'
    }
    if (@($global:BuyerPublisherMockState.Calls | Where-Object { $_.Host -ceq 'release-assets.githubusercontent.com' -and $_.Authorization }).Count -gt 0) {
        throw 'Private archive token was sent to a CDN redirect.'
    }
    Invoke-Publisher $fixture Validate -FixtureMode | Out-Null
    if ((Get-Hash (Join-Path $fixture.Stage "archive/$($fixture.BundleName)")) -cne $originalBundleHash) {
        throw 'Staged private archive bundle differs from its original bytes.'
    }
    foreach ($name in $originalHashes.Keys) {
        if ((Get-Hash (Join-Path $fixture.Stage "buyer/$name")) -cne $originalHashes[$name]) {
            throw 'Staged buyer payload differs from the original pre-archive bytes.'
        }
    }
    Write-Output 'PASS: signed private archive staged without requesting seller bytes; original bundle and buyer payload hashes preserved.'
    if ($null -ne $ComposerFixture) {
        . (Join-Path $PSScriptRoot 'buyer-disclosure.ps1')
        Assert-BuyerMsiDisclosure $index (Join-Path $fixture.Stage "buyer/heat3_povorotnik-$version.msi") `
            (Join-Path $fixture.Stage 'verify-payload/heat3_povorotnik.exe') `
            (Join-Path $fixture.Stage 'verify-payload/heat3_povorotnik.exe.integrity') $WixRoot
        # A non-fixture invocation must fail before touching even the mock API.
        $before = $global:BuyerPublisherMockState.Calls.Count
        $rejected = $false
        try { Invoke-Publisher $fixture Validate | Out-Null }
        catch {
            if ($_.Exception.Message -cne 'Reserved fixture Product ID cannot enter production buyer publication.') { throw }
            $rejected = $true
        }
        if (-not $rejected -or $global:BuyerPublisherMockState.Calls.Count -ne $before) {
            throw 'Composer fixture reached production buyer admission.'
        }
    }

    Set-Mock $fixture 'valid'
    # Non-reserved production-format identity must still fail before any
    # network read, token use, or public mutation while the adapter is HOLD.
    $ordinary = $fixture.PSObject.Copy()
    $ordinary.ProductId = '1234567890abcdef1234567890abcdef'
    foreach ($mode in @('Prepare','Publish')) {
        $liveRejected = $false
        try { Invoke-Publisher $ordinary $mode | Out-Null }
        catch {
            if ($_.Exception.Message -cne 'Production buyer transport is HOLD; trusted private authorization adapter required.') { throw }
            $liveRejected = $true
        }
        if (-not $liveRejected -or $global:BuyerPublisherMockState.Calls.Count -ne 0) {
            throw 'Unqualified buyer transport reached HTTP.'
        }
    }
    Set-Mock $fixture 'upload-failure-once'
    $failedAsExpected = $false
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null } catch { $failedAsExpected = $true }
    if (-not $failedAsExpected -or -not $global:BuyerPublisherMockState.PublicRelease -or
        -not $global:BuyerPublisherMockState.PublicRelease.draft -or
        $global:BuyerPublisherMockState.PublicRelease.assets.Count -ne 2) {
        throw 'Interrupted public upload did not leave only an unpublished, exact resumable draft.'
    }
    $mutationCount = $global:BuyerPublisherMockState.Mutations
    Invoke-Publisher $fixture Publish -FixtureMode | Out-Null
    if ($global:BuyerPublisherMockState.PublicRelease.draft -ne $false -or
        $global:BuyerPublisherMockState.PublicRelease.prerelease -ne $false -or
        $global:BuyerPublisherMockState.PublicRelease.make_latest -cne 'false' -or
        $global:BuyerPublisherMockState.PublicRelease.target_commitish -cne $fixture.CoordinatorSha -or
        $global:BuyerPublisherMockState.PublicRelease.assets.Count -ne 5 -or
        @($global:BuyerPublisherMockState.PublicRelease.assets | Where-Object { $_.name -match 'seller|archive-index' }).Count -gt 0) {
        throw 'Buyer publisher did not publish exactly the product-scoped five-file allowlist.'
    }
    $uploaded = $global:BuyerPublisherMockState.PublicBytes
    $publicText = [Text.Encoding]::UTF8.GetString($uploaded['release-provenance.json'])
    $publicRecord = $publicText | ConvertFrom-Json
    $allowedFields = @('schema_version','product_id','version','platform','artifacts')
    if ($publicRecord.schema_version -ne 1 -or $publicRecord.product_id -cne $productId -or
        $publicRecord.version -cne $version -or $publicRecord.platform -cne 'windows-x86_64' -or
        @($publicRecord.PSObject.Properties.Name).Count -ne $allowedFields.Count -or
        @($publicRecord.PSObject.Properties.Name | Where-Object { $_ -cnotin $allowedFields }).Count -ne 0 -or
        @($publicRecord.artifacts).Count -ne 3) {
        throw 'Public provenance does not match the buyer-only projection schema.'
    }
    foreach ($record in $publicRecord.artifacts) {
        if (@($record.PSObject.Properties.Name).Count -ne 3 -or
            @($record.PSObject.Properties.Name | Where-Object { $_ -cnotin @('name','sha256','size_bytes') }).Count -ne 0 -or
            $record.name -cnotin @("heat3_povorotnik-$version.msi","heat3_povorotnik-$version-20261209.zip",'update-manifest-v1.json') -or
            $record.sha256 -cne $originalHashes[$record.name] -or
            $record.sha256 -cne (Get-Hash (Join-Path $fixture.Stage "buyer/$($record.name)")) -or
            $record.sha256 -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$uploaded[$record.name])).ToLowerInvariant() -or
            [long]$record.size_bytes -ne $uploaded[$record.name].Length) {
            throw 'Public projection does not bind the exact verified buyer payload.'
        }
    }
    $publicSums = [Text.Encoding]::UTF8.GetString($uploaded['SHA256SUMS'])
    foreach ($privateValue in @($sourceSha,$runId,$sourceArtifactId,$sourceArtifactDigest,$candidateIndexSha,$coordinatorSha,'source_repository','source_commit','seller_version','archive_release_tag','Snidget-lab/heat-toolkit')) {
        if ($publicText.Contains($privateValue, [StringComparison]::Ordinal) -or
            $publicSums.Contains($privateValue, [StringComparison]::Ordinal)) {
            throw 'Private lineage leaked into public metadata.'
        }
    }
    $sumLines = @(foreach ($name in @($uploaded.Keys | Where-Object { $_ -cne 'SHA256SUMS' } | Sort-Object)) {
        $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$uploaded[$name])).ToLowerInvariant()
        "$digest *$name"
    })
    if ($publicSums -cne (($sumLines -join "`n") + "`n")) { throw 'Public checksums do not bind the projected public assets.' }
    $privateRecord = Get-Content -LiteralPath (Join-Path $fixture.Stage 'buyer/release-provenance.json') -Raw | ConvertFrom-Json
    if ($privateRecord.schema_version -ne 7 -or $privateRecord.source_commit -cne $sourceSha -or
        (Get-Hash (Join-Path $fixture.Stage 'buyer/release-provenance.json')) -cne $originalProvenanceHash) {
        throw 'Public projection modified the internal provenance.'
    }
    Write-Output 'PASS: public projection preserves buyer payload bytes and excludes private lineage from published metadata.'
    if (@($global:BuyerPublisherMockState.Calls | Where-Object Path -match '/latest').Count -gt 0) {
        throw 'Buyer publisher called the generic latest endpoint.'
    }
    $publishedMutations = $global:BuyerPublisherMockState.Mutations
    Invoke-Publisher $fixture Publish -FixtureMode | Out-Null
    if ($global:BuyerPublisherMockState.Mutations -ne $publishedMutations) {
        throw 'Exact published retry performed a public mutation.'
    }
    Write-Output 'PASS: interrupted uploads resume exactly, publish with make_latest=false, and exact retries are read-only.'
    if ($null -ne $ComposerFixture) {
        Write-Output 'PASS: same signed composer MSI, ZIP and manifest reached mock public assets unchanged.'
        return
    }

    Set-Mock $fixture 'wrong-private-target'
    $wrongTargetRejected = $false
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null } catch { $wrongTargetRejected = $true }
    if (-not $wrongTargetRejected -or $global:BuyerPublisherMockState.Mutations -ne 0) {
        throw 'Private archive release with a different source target reached public mutation.'
    }
    Write-Output 'PASS: wrong private archive target rejected before publication.'

    Set-Mock $fixture 'coordinator-main-moved'
    $coordinatorDriftRejected = $false
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null } catch { $coordinatorDriftRejected = $true }
    if (-not $coordinatorDriftRejected -or $global:BuyerPublisherMockState.Mutations -ne 0) {
        throw 'Changed coordinator main reached public mutation.'
    }
    Write-Output 'PASS: coordinator main drift rejected before publication.'

    Set-Mock $fixture 'higher-version'
    $monotonicRejected = $false
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null } catch { $monotonicRejected = $true }
    if (-not $monotonicRejected -or $global:BuyerPublisherMockState.Mutations -ne 0) {
        throw 'Buyer publisher did not reject a non-monotonic version before mutation.'
    }
    Write-Output 'PASS: non-monotonic version rejected before public mutation.'
    Set-Mock $fixture 'invalid-release-inventory'
    $invalidInventoryRejected = $false
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null }
    catch {
        if ($_.Exception.Message -cne 'Public release inventory is invalid.') { throw }
        $invalidInventoryRejected = $true
    }
    if (-not $invalidInventoryRejected -or $global:BuyerPublisherMockState.Mutations -ne 0) {
        throw 'Non-array release inventory reached public mutation.'
    }
    Write-Output 'PASS: malformed release inventory rejected before public mutation.'
    foreach ($scenario in @('higher-before-promotion','wrong-tag-before-promotion')) {
        Set-Mock $fixture $scenario
        $rejected = $false
        try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null }
        catch {
            if ($_.Exception.Message -notmatch 'newer or equal product version|exact approved coordinator commit') { throw }
            $rejected = $true
        }
        if (-not $rejected -or -not $global:BuyerPublisherMockState.PublicRelease.draft -or
            @($global:BuyerPublisherMockState.Calls | Where-Object Method -CEQ 'PATCH').Count -ne 0) {
            throw 'Changed product history or tag target did not prevent promotion.'
        }
    }
    Write-Output 'PASS: late higher version and wrong existing tag prevent promotion.'
    Set-Mock $fixture 'valid'
    Invoke-Publisher $fixture Publish -FixtureMode | Out-Null
    $global:BuyerPublisherMockState.Scenario = 'wrong-published-tag'
    $before = $global:BuyerPublisherMockState.Mutations
    $rejected = $false
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null }
    catch {
        if ($_.Exception.Message -notmatch 'exact approved coordinator commit') { throw }
        $rejected = $true
    }
    if (-not $rejected -or $global:BuyerPublisherMockState.Mutations -ne $before) {
        throw 'Published retry accepted an incorrect immutable tag target.'
    }
    Write-Output 'PASS: wrong published tag target rejected on read-only retry.'
    Set-Mock $fixture 'try-change-verified-buyer'
    Invoke-Publisher $fixture Publish -FixtureMode | Out-Null
    if ($global:BuyerPublisherMockState.BlockedWrites -ne 6 -or
        $global:BuyerPublisherMockState.PublicRelease.draft -ne $false) {
        throw 'Expected staged and five projected-file concurrent writes to be denied.'
    }
    Write-Output 'PASS: staged buyer and projected upload bytes reject concurrent writes on Windows.'
    # The public writer rejects a descriptor contaminated with private
    # lineage before touching the directory or HTTP.
    Set-Mock $fixture 'valid'
    $badDescriptor = [pscustomobject]@{
        ProductId=$fixture.ProductId; Version=$fixture.Version; CoordinatorSha=$fixture.CoordinatorSha
        PublicDirectory=$fixture.Stage; Names=@(); Records=@(); PrivateArchiveReleaseId='9001'
    }
    $rejected = $false
    try { & (Join-Path $PSScriptRoot 'publish-public-projection-fixture.ps1') -Projection $badDescriptor | Out-Null }
    catch {
        if ($_.Exception.Message -cne 'Public projection descriptor contains unsupported identity or fields.') { throw }
        $rejected = $true
    }
    if (-not $rejected -or $global:BuyerPublisherMockState.Calls.Count -ne 0) {
        throw 'Public fixture writer accepted private descriptor fields.'
    }
    Write-Output 'PASS: public writer rejects private descriptor fields and all public HTTP lacks private capability.'

    foreach ($leak in @('msi-boundary','zip-utf16','sidecar-pem')) {
        $leaky = New-Fixture (Join-Path $testRoot "leak-$leak") -Leak $leak
        $leakyIndex = Get-Content -LiteralPath $leaky.IndexPath -Raw | ConvertFrom-Json
        $leaky | Add-Member -NotePropertyName IndexTag -NotePropertyValue $leakyIndex.archive_release_tag -Force
        $leaky.Stage = Join-Path $testRoot "leak-stage-$leak"
        New-Item -ItemType Directory -Path $leaky.Stage | Out-Null
        Set-Mock $leaky 'valid'
        $rejected = $false
        try { Invoke-Publisher $leaky Prepare -FixtureMode | Out-Null }
        catch {
            if ($_.Exception.Message -cne 'Buyer disclosure screen detected a prohibited private marker.') { throw }
            $rejected = $true
        }
        if (-not $rejected -or $global:BuyerPublisherMockState.Mutations -ne 0) {
            throw 'Signed contaminated fixture did not fail before public mutation.'
        }
        $rejected = $false
        try { Invoke-Publisher $leaky Publish -FixtureMode | Out-Null }
        catch {
            if ($_.Exception.Message -cne 'Buyer disclosure screen detected a prohibited private marker.') { throw }
            $rejected = $true
        }
        if (-not $rejected -or $global:BuyerPublisherMockState.Mutations -ne 0) {
            throw 'Contaminated staged fixture reached publication.'
        }
    }
    Write-Output 'PASS: signed MSI boundary, decompressed UTF-16 executable, and sidecar private-key marker rejected before publication.'

    $badFixture = New-Fixture (Join-Path $testRoot 'tampered')
    $badIndex = [IO.File]::ReadAllBytes($badFixture.IndexPath)
    $badIndex[20] = $badIndex[20] -bxor 1
    [IO.File]::WriteAllBytes($badFixture.IndexPath, $badIndex)
    Set-Mock $badFixture 'valid'
    $global:BuyerPublisherMockState.RequestedPrivateAssetIds.Clear()
    $env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN = ''
    $tamperRejected = $false
    try { Invoke-Publisher $badFixture Validate -FixtureMode | Out-Null } catch { $tamperRejected = $true }
    if (-not $tamperRejected) { throw 'Tampered signed archive index was accepted.' }
    $noTokenRejected = $false
    Set-Mock $fixture 'valid'
    try { Invoke-Publisher $fixture Publish -FixtureMode | Out-Null } catch { $noTokenRejected = $true }
    $publicDestinationCalls = @($global:BuyerPublisherMockState.Calls | Where-Object {
        $_.Path -like '/repos/Snidget-lab/releases*' -or $_.Host -ceq 'uploads.github.test'
    })
    if (-not $noTokenRejected -or $global:BuyerPublisherMockState.Mutations -ne 0 -or $publicDestinationCalls.Count -ne 0) {
        throw 'Publisher reached the public buyer destination or mutated an API without a destination token or before final validation.'
    }
    Write-Output 'PASS: tampered index rejected; local validation needs no public token.'

    Write-Output 'Buyer publisher fixtures: PASS (seller isolation, index signature, allowlist, retry, monotonicity, and read-back).'
} finally {
    [Environment]::SetEnvironmentVariable('HEAT3_FIXTURE_UPDATE_SEED', $oldSeed, 'Process')
    [Environment]::SetEnvironmentVariable('HEAT3_UPDATE_PUBLIC_KEYRING', $oldPublicKeyring, 'Process')
    [Environment]::SetEnvironmentVariable('HEAT3_PRIVATE_ARCHIVE_READ_TOKEN', $oldReadToken, 'Process')
    [Environment]::SetEnvironmentVariable('HEAT3_PUBLIC_RELEASE_WRITE_TOKEN', $oldWriteToken, 'Process')
    if ($oldInvoke) { Set-Item -Path 'Function:\global:Invoke-WebRequest' -Value $oldInvoke.ScriptBlock -Force }
    else { Remove-Item -Path 'Function:\global:Invoke-WebRequest' -ErrorAction SilentlyContinue }
    if ($oldStateExists) { $global:BuyerPublisherMockState = $oldState }
    else { Remove-Item -Path 'Variable:\global:BuyerPublisherMockState' -ErrorAction SilentlyContinue }
    $tempBase = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $resolved = [IO.Path]::GetFullPath($testRoot)
    if ($resolved.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase) -and
        $resolved -match 'heat3-buyer-publisher-tests-[0-9a-f]{32}$' -and (Test-Path -LiteralPath $resolved)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
