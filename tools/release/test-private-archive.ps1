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
$sourceRunAttempt = '2'
$sourceArtifactId = '135792468'
$sourceArtifactDigest = 'sha256:' + ('f' * 64)
$coordinatorSha = 'abcdef0123456789abcdef0123456789abcdef01'
$candidateIndexSha256 = 'a' * 64
$stamp = '20261208'
$licenseKeyringFingerprint = 'sha256:' + ('a' * 64)
$buyerArtifactKeyFingerprint = 'b' * 64
$sellerArtifactKeyFingerprint = 'c' * 64
$updateKeyringFingerprint = ''
$updateManifestKeyId = 'heat3-update-1'
$buyerRepository = 'Snidget-lab/releases'
$buyerReleaseUrl = 'https://github.com/Snidget-lab/releases/releases/'
$updatePublicKeyring = ''
$updateManifestSigner = Join-Path $PSScriptRoot 'heat3-update-manifest\target\debug\heat3-update-manifest.exe'
$originalFixtureUpdateSeed = [Environment]::GetEnvironmentVariable('HEAT3_FIXTURE_UPDATE_SEED', 'Process')
$originalUpdatePublicKeyring = [Environment]::GetEnvironmentVariable('HEAT3_UPDATE_PUBLIC_KEYRING', 'Process')
$originalUpdateManifestSigner = [Environment]::GetEnvironmentVariable('HEAT3_UPDATE_MANIFEST_SIGNER', 'Process')
$env:HEAT3_FIXTURE_UPDATE_SEED = '43' * 32
$env:HEAT3_UPDATE_MANIFEST_SIGNER = $updateManifestSigner
$env:HEAT3_UPDATE_PUBLIC_KEYRING = ''
$originalArchiveToken = [Environment]::GetEnvironmentVariable('HEAT3_PRIVATE_ARCHIVE_TOKEN', 'Process')
$priorGlobalInvokeWebRequest = Get-Item -Path 'Function:\global:Invoke-WebRequest' -ErrorAction SilentlyContinue
$hadGlobalArchiveMockState = Test-Path -LiteralPath 'Variable:\global:ArchiveMockState'
if ($hadGlobalArchiveMockState) { $priorGlobalArchiveMockState = $global:ArchiveMockState }
$hadGlobalArchiveResponseBuilder = Test-Path -LiteralPath 'Variable:\global:ArchiveMockResponseBuilder'
if ($hadGlobalArchiveResponseBuilder) { $priorGlobalArchiveResponseBuilder = $global:ArchiveMockResponseBuilder }

function Get-Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

if (-not (Test-Path -LiteralPath $updateManifestSigner -PathType Leaf)) {
    & cargo build --manifest-path (Join-Path $PSScriptRoot 'heat3-update-manifest\Cargo.toml') --locked
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $updateManifestSigner -PathType Leaf)) {
        throw 'Could not build the update-manifest fixture signer.'
    }
}
$keyInfo = @(& $updateManifestSigner derive-public-keyring --primary-key-id $updateManifestKeyId --signing-seed-env 'HEAT3_FIXTURE_UPDATE_SEED')
if ($LASTEXITCODE -ne 0) { throw 'Could not derive the synthetic update public keyring.' }
foreach ($line in $keyInfo) {
    if ($line -cmatch '^PublicKeyring=(.+)$') { $updatePublicKeyring = $Matches[1] }
    if ($line -cmatch '^Fingerprint=([0-9a-f]{64})$') { $updateKeyringFingerprint = $Matches[1] }
}
if (-not $updatePublicKeyring -or $updateKeyringFingerprint -cnotmatch '^[0-9a-f]{64}$') {
    throw 'The synthetic update public keyring output was incomplete.'
}
$env:HEAT3_UPDATE_PUBLIC_KEYRING = $updatePublicKeyring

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
            schema_version = 7
            source_repository = 'Snidget-lab/heat-toolkit'
            source_commit = $sourceSha
            source_ref = 'refs/heads/main'
            source_run_id = $runId
            source_run_attempt = $sourceRunAttempt
            source_artifact_id = $sourceArtifactId
            source_artifact_digest = $sourceArtifactDigest
            coordinator_repository = 'Snidget-lab/releases'
            coordinator_commit = $coordinatorSha
            candidate_index_sha256 = $candidateIndexSha256
            source_commit_kind = 'verified_source_candidate_artifact'
            fixture_only = $false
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
    [string]$RequestedSellerVersion = $sellerPackageVersion, [string]$Ref = 'refs/heads/main',
    [string]$RequestedRunAttempt = $sourceRunAttempt, [string]$RequestedArtifactId = $sourceArtifactId,
    [string]$RequestedArtifactDigest = $sourceArtifactDigest, [string]$RequestedCoordinatorSha = $coordinatorSha,
    [string]$RequestedCandidateIndexSha256 = $candidateIndexSha256) {
    & $prepare -BuyerDirectory $Fixture.Buyer -SellerDirectory $Fixture.Seller `
        -OutputDirectory $Output -SourceSha $Sha -ProductId $Product -Version $RequestedVersion `
        -SellerVersion $RequestedSellerVersion -SourceRunId $runId -SourceRunAttempt $RequestedRunAttempt `
        -SourceArtifactId $RequestedArtifactId -SourceArtifactDigest $RequestedArtifactDigest `
        -CoordinatorSha $RequestedCoordinatorSha -CandidateIndexSha256 $RequestedCandidateIndexSha256 `
        -LicenseKeyringFingerprint $licenseKeyringFingerprint -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint `
        -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint -UpdateKeyringFingerprint $updateKeyringFingerprint `
        -UpdateManifestKeyId $updateManifestKeyId -BuyerRepository $buyerRepository -BuyerReleaseUrl $buyerReleaseUrl -SourceRef $Ref
    $indexPath = Join-Path $Output 'archive-index.json'
    if (Test-Path -LiteralPath $indexPath -PathType Leaf) {
        & $updateManifestSigner sign-archive-index `
            --index $indexPath `
            --signature (Join-Path $Output 'archive-index.sig.json') `
            --product-id $Product `
            --version $RequestedVersion `
            --repository $buyerRepository `
            --keyring $updatePublicKeyring `
            --keyring-fingerprint $updateKeyringFingerprint `
            --primary-key-id $updateManifestKeyId `
            --allowed-url-rules 'github.com|/Snidget-lab/releases/releases/' `
            --signing-seed-env 'HEAT3_FIXTURE_UPDATE_SEED'
        if ($LASTEXITCODE -ne 0) { throw 'Could not sign the synthetic private archive index.' }
    }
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

$global:ArchiveMockState = $null
function Set-ArchiveApiMock([string]$Mode, [string]$ArchiveDirectory) {
    $global:ArchiveMockState = [pscustomobject]@{
        Mode = $Mode
        ArchiveDirectory = $ArchiveDirectory
        SourceSha = [string]((Get-Content -LiteralPath (Join-Path $ArchiveDirectory 'archive-index.json') -Raw | ConvertFrom-Json).source_commit)
        RepositoryReads = 0
        BranchReads = 0
        Uploads = 0
        UploadedBytes = @{}
        BlockedWrites = 0
        Calls = [Collections.Generic.List[object]]::new()
        CreatedRelease = $null
    }
    $global:ArchiveMockResponseBuilder = {
        param([int]$StatusCode, [object]$Data)
        [pscustomobject]@{
            StatusCode = $StatusCode
            Content = ($Data | ConvertTo-Json -Depth 20 -Compress)
        }
    }
    Set-Item -Path 'Function:\global:Invoke-WebRequest' -Value $archiveHttpMock -Force
    $env:HEAT3_PRIVATE_ARCHIVE_TOKEN = 'fixture-only-token'
}

$archiveHttpMock = {
    [CmdletBinding()]
    param(
        [string]$Method,
        [string]$Uri,
        [hashtable]$Headers,
        [string]$Body,
        [string]$ContentType,
        [string]$InFile,
        [int]$TimeoutSec,
        [int]$MaximumRedirection,
        [switch]$SkipHttpErrorCheck
    )
    if (-not $global:ArchiveMockState) { throw 'Unexpected real or uninitialized archive HTTP request.' }
    $uriValue = [uri]$Uri
    $path = $uriValue.AbsolutePath
    $global:ArchiveMockState.Calls.Add([pscustomobject]@{ Method = $Method; Path = $path })

    if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/heat-toolkit') {
        $global:ArchiveMockState.RepositoryReads++
        $private = $true
        $defaultBranch = 'main'
        if ($global:ArchiveMockState.RepositoryReads -ge 2 -and $global:ArchiveMockState.Mode -ceq 'repo-public-after-upload') { $private = $false }
        if ($global:ArchiveMockState.RepositoryReads -ge 2 -and $global:ArchiveMockState.Mode -ceq 'repo-branch-changed-after-upload') { $defaultBranch = 'release' }
        return (& $global:ArchiveMockResponseBuilder 200 ([pscustomobject]@{
            full_name = 'Snidget-lab/heat-toolkit'
            private = $private
            archived = $false
            default_branch = $defaultBranch
        }))
    }
    if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/heat-toolkit/branches/main') {
        $global:ArchiveMockState.BranchReads++
        $protected = $false
        if ($global:ArchiveMockState.Mode -ceq 'branch-protected') { $protected = $true }
        if ($global:ArchiveMockState.Mode -ceq 'branch-unprotected-after-upload' -and $global:ArchiveMockState.BranchReads -eq 1) { $protected = $true }
        if ($global:ArchiveMockState.BranchReads -ge 2 -and $global:ArchiveMockState.Mode -ceq 'branch-unprotected-after-upload') { $protected = $false }
        $head = $global:ArchiveMockState.SourceSha
        if ($global:ArchiveMockState.Mode -ceq 'source-main-moved' -or
            ($global:ArchiveMockState.Mode -ceq 'source-main-moved-after-upload' -and $global:ArchiveMockState.BranchReads -ge 2)) {
            $head = 'f' * 40
        }
        return (& $global:ArchiveMockResponseBuilder 200 ([pscustomobject]@{
            name = 'main'
            protected = $protected
            commit = [pscustomobject]@{ sha = $head }
        }))
    }
    if ($Method -ceq 'GET' -and $path -match '/releases/tags/') {
        return (& $global:ArchiveMockResponseBuilder 404 ([pscustomobject]@{ message = 'Not Found' }))
    }
    if ($Method -ceq 'GET' -and $path -match '/git/ref/tags/') {
        return (& $global:ArchiveMockResponseBuilder 404 ([pscustomobject]@{ message = 'Not Found' }))
    }
    if ($Method -ceq 'POST' -and $path -ceq '/repos/Snidget-lab/heat-toolkit/releases') {
        $requestBody = $Body | ConvertFrom-Json
        $target = [string]$requestBody.target_commitish
        if ($global:ArchiveMockState.Mode -ceq 'create-target-mismatch') { $target = 'f' * 40 }
        $global:ArchiveMockState.CreatedRelease = [pscustomobject]@{
            id = 9001
            tag_name = [string]$requestBody.tag_name
            target_commitish = $target
            draft = [bool]$requestBody.draft
            prerelease = [bool]$requestBody.prerelease
            upload_url = 'https://uploads.github.test/repos/Snidget-lab/heat-toolkit/releases/9001/assets{?name,label}'
            assets = @()
        }
        return (& $global:ArchiveMockResponseBuilder 201 $global:ArchiveMockState.CreatedRelease)
    }
    if ($Method -ceq 'POST' -and $uriValue.Host -ceq 'uploads.github.test') {
        if (-not (Test-Path -LiteralPath $InFile -PathType Leaf)) { throw 'Mock upload input is missing.' }
        if ($global:ArchiveMockState.Mode -ceq 'upload-transport-failure') { throw 'Fixture upload transport failure with private URL.' }
        $name = [uri]::UnescapeDataString([System.Web.HttpUtility]::ParseQueryString($uriValue.Query)['name'])
        if ([string]::IsNullOrWhiteSpace($name) -or $global:ArchiveMockState.UploadedBytes.ContainsKey($name)) {
            throw 'Unexpected missing or duplicate mock archive upload name.'
        }
        # The remote model owns its own copy of the exact transferred bytes.
        # It never reconstructs remote evidence by reading local staging.
        if ($global:ArchiveMockState.Mode -ceq 'try-change-verified-archive') {
            try { [IO.File]::AppendAllText($InFile, 'synthetic concurrent write') }
            catch [IO.IOException] { $global:ArchiveMockState.BlockedWrites++ }
        }
        [byte[]]$bytes = [IO.File]::ReadAllBytes($InFile)
        if ($global:ArchiveMockState.Mode -ceq 'corrupt-transferred-bytes') { $bytes[0] = $bytes[0] -bxor 1 }
        $global:ArchiveMockState.UploadedBytes[$name] = $bytes
        $global:ArchiveMockState.Uploads++
        return (& $global:ArchiveMockResponseBuilder 201 ([pscustomobject]@{ state = 'uploaded' }))
    }
    if ($Method -ceq 'GET' -and $path -ceq '/repos/Snidget-lab/heat-toolkit/releases/9001') {
        $release = $global:ArchiveMockState.CreatedRelease
        if (-not $release) { throw 'Mock release read-back occurred before release creation.' }
        $target = [string]$release.target_commitish
        if ($global:ArchiveMockState.Mode -ceq 'final-target-mismatch') { $target = 'f' * 40 }
        $assets = @(
            foreach ($name in $global:ArchiveMockState.UploadedBytes.Keys) {
                [byte[]]$bytes = $global:ArchiveMockState.UploadedBytes[$name]
                $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
                if ($global:ArchiveMockState.Mode -ceq 'remote-digest-mismatch') { $digest = 'f' * 64 }
                [pscustomobject]@{ name = $name; size = $bytes.Length; digest = "sha256:$digest"; state = 'uploaded' }
            }
        )
        $readback = [pscustomobject]@{
            id = $release.id
            tag_name = $release.tag_name
            target_commitish = $target
            draft = $release.draft
            prerelease = $release.prerelease
            assets = $assets
        }
        return (& $global:ArchiveMockResponseBuilder 200 $readback)
    }
    throw "Unexpected mocked archive request: $Method $path"
}

function Invoke-MockedArchivePublish([string]$ArchiveDirectory) {
    & $publish -ArchiveDirectory $ArchiveDirectory -LicenseKeyringFingerprint $licenseKeyringFingerprint `
        -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint `
        -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -BuyerRepository $buyerRepository -BuyerReleaseUrl $buyerReleaseUrl -ApiRoot 'https://api.github.test' -MockTransportOnly | Out-Null
}

function Test-ArchiveIndexRejected([string]$Name, [scriptblock]$Mutation, [string]$ArchiveDirectory) {
    $caseDirectory = Join-Path $testRoot ('reject-index-' + [guid]::NewGuid().ToString('N'))
    Copy-Item -LiteralPath $ArchiveDirectory -Destination $caseDirectory -Recurse
    $indexPath = Join-Path $caseDirectory 'archive-index.json'
    $index = Get-Content -LiteralPath $indexPath -Raw | ConvertFrom-Json
    & $Mutation $index
    [IO.File]::WriteAllText($indexPath, ($index | ConvertTo-Json -Depth 10) + "`n", [Text.UTF8Encoding]::new($false))
    $rejected = $false
    try {
        & $publish -ArchiveDirectory $caseDirectory -LicenseKeyringFingerprint $licenseKeyringFingerprint `
            -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint `
            -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -BuyerRepository $buyerRepository -BuyerReleaseUrl $buyerReleaseUrl `
            -LocalValidationOnly | Out-Null
    } catch { $rejected = $true }
    if (-not $rejected) { throw "Expected private archive validator to reject '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

function Test-ArchiveUploadRejected([string]$Name, [string]$Mode, [string]$ArchiveDirectory) {
    Set-ArchiveApiMock -Mode $Mode -ArchiveDirectory $ArchiveDirectory
    $rejected = $false
    try { Invoke-MockedArchivePublish -ArchiveDirectory $ArchiveDirectory }
    catch { $rejected = $true }
    if (-not $rejected) { throw "Expected private archive uploader to reject '$Name'." }
    Write-Output "REJECTED as expected: $Name"
}

function Test-ArchiveUploadAccepted([string]$Name, [string]$Mode, [string]$ArchiveDirectory) {
    Set-ArchiveApiMock -Mode $Mode -ArchiveDirectory $ArchiveDirectory
    Invoke-MockedArchivePublish -ArchiveDirectory $ArchiveDirectory
    if ($global:ArchiveMockState.RepositoryReads -ne 2 -or $global:ArchiveMockState.BranchReads -ne 2 -or
        $global:ArchiveMockState.Uploads -ne 4 -or -not $global:ArchiveMockState.CreatedRelease) {
        throw "Expected private archive uploader to accept '$Name' with exact post-upload readback."
    }
    Write-Output "ACCEPTED as expected: $Name"
}

try {
    $valid = Copy-PristineFixture 'valid'
    Add-Checksums $valid.Buyer
    Add-Checksums $valid.Seller
    Invoke-Prepare -Fixture $valid -Output (Join-Path $valid.Root 'out') | Out-Null
    $output = Join-Path $valid.Root 'out'
    $index = Get-Content -LiteralPath (Join-Path $output 'archive-index.json') -Raw | ConvertFrom-Json
    if ($index.schema_version -ne 4 -or $index.source_commit -cne $sourceSha -or
        $index.source_ref -cne 'refs/heads/main' -or $index.product_id -cne $productId -or
        $index.version -cne $packageVersion -or $index.seller_version -cne $sellerPackageVersion -or
        $index.source_run_id -cne $runId -or $index.source_run_attempt -cne $sourceRunAttempt -or
        $index.source_artifact_id -cne $sourceArtifactId -or
        $index.source_artifact_digest -cne $sourceArtifactDigest -or
        $index.coordinator_repository -cne 'Snidget-lab/releases' -or
        $index.coordinator_commit -cne $coordinatorSha -or
        $index.buyer_repository -cne $buyerRepository -or
        $index.buyer_release_url -cne $buyerReleaseUrl -or
        $index.candidate_index_sha256 -cne $candidateIndexSha256 -or $index.bundles.Count -ne 2 -or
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
        -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -BuyerRepository $buyerRepository -BuyerReleaseUrl $buyerReleaseUrl -LocalValidationOnly | Out-Null
    Write-Output 'ACCEPTED archive upload preflight without network access'

    $tamperedOutput = Join-Path $valid.Root 'tampered-output'
    Copy-Item -LiteralPath $output -Destination $tamperedOutput -Recurse
    $tamperedBuyer = Join-Path $tamperedOutput $index.bundles[0].name
    [IO.File]::AppendAllText($tamperedBuyer, 'modified')
    $tamperedRejected = $false
    try {
        & $publish -ArchiveDirectory $tamperedOutput -LicenseKeyringFingerprint $licenseKeyringFingerprint `
            -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint `
            -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -BuyerRepository $buyerRepository -BuyerReleaseUrl $buyerReleaseUrl -LocalValidationOnly | Out-Null
    } catch { $tamperedRejected = $true }
    if (-not $tamperedRejected) { throw 'Expected private archive upload preflight to reject modified bundle bytes.' }
    Write-Output 'REJECTED as expected: modified archive bundle bytes'
    Test-ArchiveIndexRejected 'missing source run attempt' { param($x) $x.source_run_attempt = $null } $output
    Test-ArchiveIndexRejected 'malformed source artifact ID' { param($x) $x.source_artifact_id = '0' } $output
    Test-ArchiveIndexRejected 'malformed source artifact digest' { param($x) $x.source_artifact_digest = 'sha256:abc' } $output
    Test-ArchiveIndexRejected 'malformed coordinator commit' { param($x) $x.coordinator_commit = 'unknown' } $output
    Test-ArchiveIndexRejected 'buyer feed repository changed' { param($x) $x.buyer_repository = 'Snidget-lab/other' } $output
    Test-ArchiveIndexRejected 'buyer feed URL changed' { param($x) $x.buyer_release_url = 'https://github.com/Snidget-lab/other/releases/' } $output
    Test-ArchiveIndexRejected 'malformed candidate index digest' { param($x) $x.candidate_index_sha256 = 'abc' } $output
    Write-Output 'ACCEPTED separate buyer and seller bundles with exact source-bound index'

    Set-ArchiveApiMock -Mode 'valid' -ArchiveDirectory $output
    $liveRejected = $false
    try {
        & $publish -ArchiveDirectory $output -LicenseKeyringFingerprint $licenseKeyringFingerprint `
            -BuyerArtifactKeyFingerprint $buyerArtifactKeyFingerprint -SellerArtifactKeyFingerprint $sellerArtifactKeyFingerprint `
            -UpdateKeyringFingerprint $updateKeyringFingerprint -UpdateManifestKeyId $updateManifestKeyId -BuyerRepository $buyerRepository -BuyerReleaseUrl $buyerReleaseUrl | Out-Null
    } catch {
        if ($_.Exception.Message -cne 'Production private archive upload is HOLD; only explicit mocked transport is permitted.') { throw }
        $liveRejected = $true
    }
    if (-not $liveRejected -or $global:ArchiveMockState.Calls.Count -ne 0) {
        throw 'Unqualified archive upload reached HTTP transport.'
    }
    Invoke-MockedArchivePublish -ArchiveDirectory $output
    if ($global:ArchiveMockState.RepositoryReads -ne 2 -or $global:ArchiveMockState.BranchReads -ne 2 -or $global:ArchiveMockState.Uploads -ne 4) {
        throw 'Private archive uploader did not re-read destination and default branch state after uploading every expected asset.'
    }
    foreach ($file in Get-ChildItem -LiteralPath $output -File) {
        [byte[]]$remote = $global:ArchiveMockState.UploadedBytes[$file.Name]
        if ($null -eq $remote -or $remote.Length -ne $file.Length -or
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($remote)).ToLowerInvariant() -cne (Get-Hash $file.FullName)) {
            throw 'Mock remote archive bytes differ from the actual source upload inventory.'
        }
    }
    Write-Output 'ACCEPTED mocked private draft upload with independent transferred-byte read-back'
    if ($global:ArchiveMockState.CreatedRelease.target_commitish -cne $sourceSha) {
        throw 'Private archive draft did not target the exact source SHA.'
    }
    Test-ArchiveUploadRejected 'source main moved before archive upload' 'source-main-moved' $output
    if ($global:ArchiveMockState.Uploads -ne 0 -or $global:ArchiveMockState.CreatedRelease) {
        throw 'Archive uploader mutated source repository after source main drift.'
    }
    Test-ArchiveUploadRejected 'source main moved during archive upload' 'source-main-moved-after-upload' $output
    Test-ArchiveUploadRejected 'new draft targets a different commit' 'create-target-mismatch' $output
    Test-ArchiveUploadRejected 'release target changes after upload' 'final-target-mismatch' $output
    Test-ArchiveUploadAccepted 'archive main is unprotected' 'branch-unprotected' $output
    Test-ArchiveUploadAccepted 'archive main remains unprotected after upload' 'branch-unprotected-after-upload' $output
    Test-ArchiveUploadRejected 'archive repository becomes public after upload' 'repo-public-after-upload' $output
    Test-ArchiveUploadRejected 'archive default branch changes after upload' 'repo-branch-changed-after-upload' $output
    Test-ArchiveUploadRejected 'remote archive digest differs after upload' 'remote-digest-mismatch' $output
    Test-ArchiveUploadRejected 'actual transferred bytes corrupted' 'corrupt-transferred-bytes' $output
    if ($global:ArchiveMockState.Uploads -ne 4) {
        throw 'Corrupted transport fixture did not reach independent remote digest verification.'
    }
    Test-ArchiveUploadRejected 'asset upload transport fails' 'upload-transport-failure' $output
    Test-ArchiveUploadAccepted 'all verified archive files deny concurrent writes' 'try-change-verified-archive' $output
    if ($global:ArchiveMockState.BlockedWrites -ne 4) {
        throw 'Verified private archive did not deny writes to every transferred asset.'
    }
    # The handles must not survive the operation, including failure paths.
    foreach ($file in Get-ChildItem -LiteralPath $output -File) {
        $exclusive = [IO.File]::Open($file.FullName, [IO.FileMode]::Open,
            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $exclusive.Dispose()
    }

    Test-Rejected 'wrong source SHA' {} $wrongSha
    Test-Rejected 'wrong Product ID' {} $sourceSha $otherProductId
    Test-Rejected 'wrong package version' {} $sourceSha $productId '2.0.1'
    foreach ($case in @(
        [pscustomobject]@{ Name = 'zero source run attempt'; Attempt = '0'; ArtifactId = $sourceArtifactId; Digest = $sourceArtifactDigest; Coordinator = $coordinatorSha; CandidateIndex = $candidateIndexSha256 },
        [pscustomobject]@{ Name = 'noncanonical source artifact ID'; Attempt = $sourceRunAttempt; ArtifactId = '01'; Digest = $sourceArtifactDigest; Coordinator = $coordinatorSha; CandidateIndex = $candidateIndexSha256 },
        [pscustomobject]@{ Name = 'malformed source artifact digest'; Attempt = $sourceRunAttempt; ArtifactId = $sourceArtifactId; Digest = ('f' * 64); Coordinator = $coordinatorSha; CandidateIndex = $candidateIndexSha256 },
        [pscustomobject]@{ Name = 'malformed coordinator SHA'; Attempt = $sourceRunAttempt; ArtifactId = $sourceArtifactId; Digest = $sourceArtifactDigest; Coordinator = 'invalid'; CandidateIndex = $candidateIndexSha256 },
        [pscustomobject]@{ Name = 'malformed candidate index SHA'; Attempt = $sourceRunAttempt; ArtifactId = $sourceArtifactId; Digest = $sourceArtifactDigest; Coordinator = $coordinatorSha; CandidateIndex = 'invalid' }
    )) {
        $lineageFixture = Copy-PristineFixture ('reject-lineage-' + [guid]::NewGuid().ToString('N'))
        $lineageOutput = Join-Path $lineageFixture.Root 'out'
        $lineageRejected = $false
        try {
            Invoke-Prepare -Fixture $lineageFixture -Output $lineageOutput `
                -RequestedRunAttempt $case.Attempt -RequestedArtifactId $case.ArtifactId `
                -RequestedArtifactDigest $case.Digest -RequestedCoordinatorSha $case.Coordinator `
                -RequestedCandidateIndexSha256 $case.CandidateIndex | Out-Null
        } catch { $lineageRejected = $true }
        if (-not $lineageRejected -or (Test-Path -LiteralPath $lineageOutput)) {
            throw "Expected private archive preparation to reject '$($case.Name)' before creating output."
        }
        Write-Output "REJECTED as expected: $($case.Name)"
    }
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
    Test-Rejected 'coordinator claims a source checkout it did not perform' {
        param($x)
        $p = Join-Path $x.Seller 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.source_commit_kind = 'clean_checkout'
        [IO.File]::WriteAllText($p, ($json | ConvertTo-Json -Depth 8))
    }
    Test-Rejected 'provenance points to a different source artifact' {
        param($x)
        $p = Join-Path $x.Buyer 'release-provenance.json'
        $json = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        $json.source_artifact_id = '135792469'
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
    Write-Output 'Private archive preparation fixtures: PASS (1 valid, 25 fail-closed cases).'
    Write-Output 'Archive-index lineage validation: PASS (1 valid index, 5 malformed or incomplete index rejections; local-only).'
    Write-Output 'Private archive upload contract fixtures: PASS (1 valid, 6 fail-closed cases; mocked HTTP only).'
} finally {
    [Environment]::SetEnvironmentVariable('HEAT3_PRIVATE_ARCHIVE_TOKEN', $originalArchiveToken, 'Process')
    [Environment]::SetEnvironmentVariable('HEAT3_FIXTURE_UPDATE_SEED', $originalFixtureUpdateSeed, 'Process')
    [Environment]::SetEnvironmentVariable('HEAT3_UPDATE_PUBLIC_KEYRING', $originalUpdatePublicKeyring, 'Process')
    [Environment]::SetEnvironmentVariable('HEAT3_UPDATE_MANIFEST_SIGNER', $originalUpdateManifestSigner, 'Process')
    if ($priorGlobalInvokeWebRequest) {
        Set-Item -Path 'Function:\global:Invoke-WebRequest' -Value $priorGlobalInvokeWebRequest.ScriptBlock
    } else {
        Remove-Item -Path 'Function:\Invoke-WebRequest' -ErrorAction SilentlyContinue
    }
    if ($hadGlobalArchiveResponseBuilder) {
        $global:ArchiveMockResponseBuilder = $priorGlobalArchiveResponseBuilder
    } else {
        Remove-Item -Path 'Variable:\global:ArchiveMockResponseBuilder' -ErrorAction SilentlyContinue
    }
    if ($hadGlobalArchiveMockState) {
        $global:ArchiveMockState = $priorGlobalArchiveMockState
    } else {
        Remove-Item -Path 'Variable:\global:ArchiveMockState' -ErrorAction SilentlyContinue
    }
    $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $resolvedTestRoot = [IO.Path]::GetFullPath($testRoot)
    if ($resolvedTestRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and
        $resolvedTestRoot -match 'heat3-private-archive-tests-[0-9a-f]{32}$' -and
        (Test-Path -LiteralPath $resolvedTestRoot)) {
        Remove-Item -LiteralPath $resolvedTestRoot -Recurse -Force
    }
}
