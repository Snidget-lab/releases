param([string]$WixRoot = $env:WIX, [string]$HandoffDirectory)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'The private candidate composer fixture requires Windows.'
}

$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
$prefix = 'heat3-private-composer-test-'
$root = [IO.Path]::GetFullPath((Join-Path $tempRoot ($prefix + [guid]::NewGuid().ToString('N'))))
if (-not $root.StartsWith($tempRoot + $prefix, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $root)) {
    throw 'Could not allocate an owned private composer fixture directory.'
}

# An explicit handoff must be a new fixed-name child of an owned temporary
# test directory. It is not a production archive or an upload destination.
$splitHandoff = -not [string]::IsNullOrWhiteSpace($HandoffDirectory)
if ($splitHandoff) {
    if (-not [IO.Path]::IsPathFullyQualified($HandoffDirectory)) {
        throw 'Fixture handoff must use an absolute temporary directory.'
    }
    $handoff = [IO.Path]::GetFullPath($HandoffDirectory).TrimEnd('\', '/')
    $parent = Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($handoff)) -Force
    if ([IO.Path]::GetFileName($handoff) -cne 'composer-handoff' -or
        -not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not $parent.Parent.FullName.TrimEnd('\', '/').Equals($tempRoot.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase) -or
        $parent.Name -cnotmatch '^heat-authorization-tooling-[A-Za-z0-9_-]+$' -or
        (Test-Path -LiteralPath $handoff)) {
        throw 'Fixture handoff must be a new child of the dedicated authorization fixture temp root.'
    }
} else { $handoff = Join-Path $root 'composer-handoff' }

$releaseRoot = $PSScriptRoot
$artifactManifest = Join-Path $releaseRoot 'heat3-artifact-sign\Cargo.toml'
$updateManifest = Join-Path $releaseRoot 'heat3-update-manifest\Cargo.toml'
$artifactSigner = Join-Path $releaseRoot 'heat3-artifact-sign\target\debug\heat3-artifact-sign.exe'
$updateSigner = Join-Path $releaseRoot 'heat3-update-manifest\target\debug\heat3-update-manifest.exe'
$fixtureExampleRoot = Join-Path $releaseRoot 'heat3-artifact-sign\target\debug\examples'
$fixtureGenerator = Join-Path $fixtureExampleRoot 'protected-pe-fixture.exe'
$candidateValidator = Join-Path $releaseRoot 'assert-private-candidate-artifact.ps1'
$composer = Join-Path $releaseRoot 'compose-private-candidate.ps1'
$script:Certificates = [Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
$environmentNames = @(
    'HEAT3_ARTIFACT_SIGNING_SEED', 'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED', 'HEAT3_UPDATE_SIGNING_SEED',
    'HEAT3_CODESIGN_SELF_SIGNED', 'HEAT3_CODESIGN_CERT_SHA256',
    'HEAT3_CODESIGN_CERT_BASE64', 'HEAT3_CODESIGN_CERT_PASSWORD',
    'HEAT_LICENSE_MANAGER_CODESIGN_SELF_SIGNED', 'HEAT_LICENSE_MANAGER_CODESIGN_CERT_SHA256',
    'HEAT_LICENSE_MANAGER_CODESIGN_CERT_BASE64', 'HEAT_LICENSE_MANAGER_CODESIGN_CERT_PASSWORD'
)
$originalValues = @{}
foreach ($name in $environmentNames) { $originalValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Set-ProcessEnvironment([string]$Name, [AllowNull()][string]$Value) {
    [Environment]::SetEnvironmentVariable($Name, $Value, 'Process')
}

function Get-FixtureCredentials([string]$Path) {
    $values = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $separator = $line.IndexOf('=')
        if ($separator -le 0) { throw 'Fixture credential file has a malformed entry.' }
        $name = $line.Substring(0, $separator)
        if ($values.ContainsKey($name)) { throw 'Fixture credential file has a duplicate entry.' }
        $values[$name] = $line.Substring($separator + 1)
    }
    return $values
}

function New-FixtureCertificate([string]$Profile) {
    $subject = "CN=HEAT3 temporary composer $Profile fixture"
    $certificate = New-SelfSignedCertificate -Subject $subject -Type CodeSigningCert `
        -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048 `
        -HashAlgorithm SHA256 -KeyUsage DigitalSignature -NotAfter (Get-Date).AddDays(2)
    $script:Certificates.Add($certificate)
    $passwordText = [guid]::NewGuid().ToString('N')
    $password = ConvertTo-SecureString $passwordText -AsPlainText -Force
    $pfxPath = Join-Path $root "$Profile-fixture.pfx"
    Export-PfxCertificate -Cert $certificate -FilePath $pfxPath -Password $password `
        -ChainOption EndEntityCertOnly | Out-Null
    $pfxBytes = [IO.File]::ReadAllBytes($pfxPath)
    try { $encoded = [Convert]::ToBase64String($pfxBytes) }
    finally {
        [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
        Remove-Item -LiteralPath $pfxPath -Force
    }
    $pin = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData)).ToLowerInvariant()
    $prefixName = if ($Profile -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
    Set-ProcessEnvironment "${prefixName}_SELF_SIGNED" '1'
    Set-ProcessEnvironment "${prefixName}_CERT_SHA256" $pin
    Set-ProcessEnvironment "${prefixName}_CERT_BASE64" $encoded
    Set-ProcessEnvironment "${prefixName}_CERT_PASSWORD" $passwordText
    return [pscustomobject]@{ Thumbprint = $certificate.Thumbprint }
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $templatePath = Join-Path $root 'template.exe'
    $templateSource = Join-Path $root 'Fixture.cs'
    $compileScript = Join-Path $root 'compile-fixture.ps1'
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $windowsPowerShell)) {
        throw 'Windows PowerShell is required to compile the temporary x64 PE fixture.'
    }
    Set-Content -LiteralPath $templateSource -Encoding ASCII -Value @'
public static class Heat3ComposerFixture {
    public static int Main(string[] args) { return 0; }
}
'@
    Set-Content -LiteralPath $compileScript -Encoding ASCII -Value @'
param([string]$Source, [string]$Output)
$parameters = [System.CodeDom.Compiler.CompilerParameters]::new()
$parameters.CompilerOptions = '/platform:x64'
$parameters.OutputAssembly = $Output
$parameters.GenerateExecutable = $true
Add-Type -Path $Source -CompilerParameters $parameters
'@
    & $windowsPowerShell -NoLogo -NoProfile -NonInteractive -File $compileScript $templateSource $templatePath
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $templatePath -PathType Leaf)) {
        throw "Could not compile the temporary x64 PE template (exit $LASTEXITCODE)."
    }

    cargo build --manifest-path $artifactManifest --locked --bin heat3-artifact-sign
    if ($LASTEXITCODE -ne 0) { throw 'Coordinator artifact signer fixture build failed.' }
    cargo build --manifest-path $updateManifest --locked --bin heat3-update-manifest
    if ($LASTEXITCODE -ne 0) { throw 'Coordinator update manifest signer fixture build failed.' }
    cargo run --manifest-path $artifactManifest --locked --example protected-pe-fixture -- `
        --template $templatePath --output (Join-Path $root ('heat3-protected-pe-fixture-' + [guid]::NewGuid().ToString('N')))
    if ($LASTEXITCODE -ne 0) { throw 'Coordinator protected PE fixture generator failed.' }

    $generatedRoot = @(Get-ChildItem -LiteralPath $root -Directory -Force |
        Where-Object Name -Like 'heat3-protected-pe-fixture-*')[0].FullName
    if (-not $generatedRoot) { throw 'Coordinator protected PE fixture output is missing.' }
    $candidateRoot = Join-Path $root 'candidate'
    New-Item -ItemType Directory -Path $candidateRoot | Out-Null
    foreach ($name in @('buyer', 'seller')) {
        Move-Item -LiteralPath (Join-Path $generatedRoot $name) -Destination (Join-Path $candidateRoot $name)
    }
    $licenseKeyringPath = Join-Path $root 'license-public-keyring.txt'
    $credentialsPath = Join-Path $root 'fixture-credentials.env'
    Move-Item -LiteralPath (Join-Path $generatedRoot 'license-public-keyring.txt') -Destination $licenseKeyringPath
    Move-Item -LiteralPath (Join-Path $generatedRoot 'fixture-credentials.env') -Destination $credentialsPath
    $credentials = Get-FixtureCredentials $credentialsPath
    Remove-Item -LiteralPath $credentialsPath -Force

    foreach ($mapping in @(
        @{ Name = 'HEAT3_ARTIFACT_SIGNING_SEED'; Source = 'HEAT3_BUYER_ARTIFACT_SEED' },
        @{ Name = 'HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED'; Source = 'HEAT3_SELLER_ARTIFACT_SEED' },
        @{ Name = 'HEAT3_UPDATE_SIGNING_SEED'; Source = 'HEAT3_UPDATE_SIGNING_SEED' }
    )) { Set-ProcessEnvironment $mapping.Name $credentials[$mapping.Source] }

    $productId = '00000000000000000000000000000001'
    $fileSpecs = @(
        [pscustomobject]@{ Profile = 'buyer'; Path = 'buyer/heat3_povorotnik.exe' },
        [pscustomobject]@{ Profile = 'buyer'; Path = 'buyer/heat-update-helper.exe' },
        [pscustomobject]@{ Profile = 'seller'; Path = 'seller/heat-license-manager.exe' }
    )
    $records = foreach ($spec in $fileSpecs) {
        $path = Join-Path $candidateRoot $spec.Path.Replace('/', '\')
        $item = Get-Item -LiteralPath $path -Force
        [ordered]@{
            profile = $spec.Profile
            path = $spec.Path
            sha256 = Get-Sha256 $path
            size_bytes = [long]$item.Length
        }
    }
    $sourceSha = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(20)).ToLowerInvariant()
    $sourceRunId = '731946028571803216'
    $sourceRunAttempt = '1'
    $artifactId = '9001'
    $candidateIndex = [ordered]@{
        schema_version = 1
        source_repository = 'Snidget-lab/heat-toolkit'
        source_ref = 'refs/heads/main'
        source_commit = $sourceSha
        source_tree_dirty = $false
        fixture_only = $true
        source_run_id = [long]$sourceRunId
        source_run_attempt = [int]$sourceRunAttempt
        product_id = $productId
        public_build_diversifier = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes([guid]::NewGuid().ToString('N')))).ToLowerInvariant()
        buyer_version = '2.0.0'
        seller_version = '0.1.0'
        target = 'x86_64-pc-windows-msvc'
        buyer_features = @('offline-release', 'online-updates')
        seller_features = @('protected-exe')
        files = @($records)
    }
    $candidateIndexPath = Join-Path $candidateRoot 'candidate-index.json'
    $indexText = ($candidateIndex | ConvertTo-Json -Depth 10) + "`n"
    [IO.File]::WriteAllText($candidateIndexPath, $indexText, [Text.UTF8Encoding]::new($false))
    $indexSha = Get-Sha256 $candidateIndexPath
    $artifactDigest = "sha256:$indexSha"
    $coordinatorSha = 'b' * 40

    $productionValidationRejectedFixture = $false
    try {
        & $candidateValidator -CandidateDirectory $candidateRoot -SourceSha $sourceSha `
            -SourceRunId $sourceRunId -SourceRunAttempt $sourceRunAttempt -ArtifactId $artifactId `
            -ExpectedProductId $productId | Out-Null
    } catch { $productionValidationRejectedFixture = $true }
    if (-not $productionValidationRejectedFixture) {
        throw 'Production candidate validation accepted a fixture-only artifact.'
    }

    $buyerCertificate = New-FixtureCertificate 'buyer'
    $sellerCertificate = New-FixtureCertificate 'seller'
    $commonArguments = @{
        CandidateDirectory = $candidateRoot
        OutputDirectory = (Join-Path $root 'composed')
        SourceSha = $sourceSha
        SourceRunId = $sourceRunId
        SourceRunAttempt = $sourceRunAttempt
        SourceArtifactId = $artifactId
        SourceArtifactDigest = $artifactDigest
        ExpectedCandidateIndexSha256 = $indexSha
        CoordinatorSha = $coordinatorSha
        ExpectedProductId = $productId
        LicensePublicKeyring = [IO.File]::ReadAllText($licenseKeyringPath)
        LicenseKeyringFingerprint = $credentials.HEAT3_LICENSE_KEYRING_FINGERPRINT
        BuyerArtifactPublicKeys = $credentials.HEAT3_BUYER_ARTIFACT_PUBLIC_KEYS
        BuyerArtifactKeyFingerprint = $credentials.HEAT3_BUYER_ARTIFACT_FINGERPRINT
        BuyerArtifactKeyId = $credentials.HEAT3_BUYER_ARTIFACT_KEY_ID
        SellerArtifactPublicKeys = $credentials.HEAT3_SELLER_ARTIFACT_PUBLIC_KEYS
        SellerArtifactKeyFingerprint = $credentials.HEAT3_SELLER_ARTIFACT_FINGERPRINT
        SellerArtifactKeyId = $credentials.HEAT3_SELLER_ARTIFACT_KEY_ID
        UpdatePublicKeyring = $credentials.HEAT3_UPDATE_PUBLIC_KEYRING
        UpdateKeyringFingerprint = $credentials.HEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT
        UpdatePrimaryKeyId = $credentials.HEAT3_UPDATE_PRIMARY_KEY_ID
        BuyerRepository = 'Snidget-lab/releases'
        BuyerReleaseUrl = 'https://github.com/Snidget-lab/releases/releases/'
        ArchiveDate = '20261209'
        WixRoot = $WixRoot
        ArtifactSignerPath = $artifactSigner
        UpdateManifestSignerPath = $updateSigner
        CandidateValidatorPath = $candidateValidator
    }
    # The composer must reject before any credential access, candidate
    # validation or output mutation, including a nonfixture claim for the
    # reserved ID. Use the same argument contract and expect the exact guard.
    $modeRejected = $false
    try { & $composer @commonArguments | Out-Null }
    catch {
        if ($_.Exception.Message -cne 'Reserved fixture Product ID requires fixture-only mode, and vice versa.') { throw }
        $modeRejected = $true
    }
    if (-not $modeRejected -or (Test-Path -LiteralPath $commonArguments.OutputDirectory)) {
        throw 'Composer did not reject reserved ID before composition.'
    }
    $liveArguments = $commonArguments.Clone()
    $liveArguments.ExpectedProductId = '1234567890abcdef1234567890abcdef'
    $liveRejected = $false
    try { & $composer @liveArguments | Out-Null }
    catch {
        if ($_.Exception.Message -cne 'Production composition is HOLD; trusted private authorization adapter required.') { throw }
        $liveRejected = $true
    }
    if (-not $liveRejected -or (Test-Path -LiteralPath $commonArguments.OutputDirectory)) {
        throw 'Unqualified production composition reached local output.'
    }
    $fixtureArguments = $commonArguments.Clone()
    $fixtureArguments.FixtureOnly = $true
    # Fault injection is confined to a temporary copy of the validator
    # used by this fixture. Change a binary after validation and before
    # composer copying, while leaving its approved index unchanged.
    $mutatingValidator = Join-Path $root 'mutating-validator.ps1'
    $validatorText = Get-Content -LiteralPath $candidateValidator -Raw
    $returnAnchor = 'return [pscustomobject]@{'
    if ([regex]::Matches($validatorText, [regex]::Escape($returnAnchor)).Count -ne 1) {
        throw 'Fixture cannot identify the validated inventory return point.'
    }
    $validatorText = $validatorText.Replace($returnAnchor, @'
$changed = Join-Path $CandidateDirectory 'buyer/heat3_povorotnik.exe'
[IO.File]::AppendAllText($changed, 'synthetic change after inventory validation')
return [pscustomobject]@{
'@)
    [IO.File]::WriteAllText($mutatingValidator, $validatorText, [Text.UTF8Encoding]::new($false))
    $candidateExe = Join-Path $candidateRoot 'buyer/heat3_povorotnik.exe'
    $originalExe = [IO.File]::ReadAllBytes($candidateExe)
    $fixtureEnv = @{}
    foreach ($name in $environmentNames) { $fixtureEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    $faultArguments = $fixtureArguments.Clone()
    $faultArguments.CandidateValidatorPath = $mutatingValidator
    $faultArguments.OutputDirectory = Join-Path $root 'fault-output'
    $faultRejected = $false
    try { & $composer @faultArguments | Out-Null }
    catch {
        if ($_.Exception.Message -cne 'Candidate executable changed after approved inventory validation.') { throw }
        $faultRejected = $true
    } finally {
        [IO.File]::WriteAllBytes($candidateExe, $originalExe)
        foreach ($name in $environmentNames) { Set-ProcessEnvironment $name $fixtureEnv[$name] }
        $fixtureEnv.Clear()
    }
    if (-not $faultRejected -or @(Get-ChildItem -LiteralPath $faultArguments.OutputDirectory -File -Recurse).Count -ne 0) {
        throw 'Changed candidate reached composition output.'
    }
    Write-Output 'PASS: candidate changed after validation rejected before signing.'
    & $composer @fixtureArguments | Out-Null

    $buyerOutput = Join-Path $commonArguments.OutputDirectory 'buyer'
    $sellerOutput = Join-Path $commonArguments.OutputDirectory 'seller'
    $buyerProvenance = Get-Content -LiteralPath (Join-Path $buyerOutput 'release-provenance.json') -Raw | ConvertFrom-Json
    $sellerProvenance = Get-Content -LiteralPath (Join-Path $sellerOutput 'release-provenance.json') -Raw | ConvertFrom-Json
    if ($buyerProvenance.fixture_only -ne $true -or $buyerProvenance.application -cne 'buyer' -or
        $buyerProvenance.product_id -cne $productId -or $sellerProvenance.fixture_only -ne $true -or
        $sellerProvenance.application -cne 'seller' -or $null -ne $sellerProvenance.product_id) {
        throw 'Buyer/seller provenance does not preserve the synthetic fixture and product boundary.'
    }
    $buyerNames = @(Get-ChildItem -LiteralPath $buyerOutput -File | ForEach-Object Name | Sort-Object)
    $sellerNames = @(Get-ChildItem -LiteralPath $sellerOutput -File | ForEach-Object Name | Sort-Object)
    $expectedBuyer = @('SHA256SUMS', 'heat3_povorotnik-2.0.0-20261209.zip', 'heat3_povorotnik-2.0.0.msi', 'release-provenance.json', 'update-manifest-v1.json') | Sort-Object
    $expectedSeller = @('SHA256SUMS', 'heat-license-manager-0.1.0-20261209.zip', 'heat-license-manager-0.1.0.msi', 'release-provenance.json') | Sort-Object
    if ($buyerNames.Count -ne $expectedBuyer.Count -or
        @(Compare-Object -ReferenceObject $expectedBuyer -DifferenceObject $buyerNames -CaseSensitive).Count -gt 0 -or
        $sellerNames.Count -ne $expectedSeller.Count -or
        @(Compare-Object -ReferenceObject $expectedSeller -DifferenceObject $sellerNames -CaseSensitive).Count -gt 0) {
        throw 'Buyer/seller composer staging does not match the exact asset allowlists.'
    }
    # Inspect the actual signed composer MSI without installing it. Its
    # fixture provenance remains non-publishable and the production archive
    # rejection below remains mandatory.
    . (Join-Path $releaseRoot 'buyer-disclosure.ps1')
    $zipExtract = Join-Path $root 'buyer-zip-inspection'
    Expand-Archive -LiteralPath (Join-Path $buyerOutput 'heat3_povorotnik-2.0.0-20261209.zip') -DestinationPath $zipExtract
    $disclosureIndex = [pscustomobject]@{
        source_commit = $sourceSha
        source_artifact_digest = $artifactDigest
        candidate_index_sha256 = $indexSha
        archive_release_tag = "heat3-$productId-v2.0.0-lm-v0.1.0-$($sourceSha.Substring(0,12))-r$sourceRunId"
        source_run_id = $sourceRunId
        source_artifact_id = $artifactId
    }
    Assert-BuyerMsiDisclosure $disclosureIndex (Join-Path $buyerOutput 'heat3_povorotnik-2.0.0.msi') `
        (Join-Path $zipExtract 'heat3_povorotnik.exe') (Join-Path $zipExtract 'heat3_povorotnik.exe.integrity') $WixRoot
    Write-Output 'PASS: signed composer buyer MSI extracted and screened; EXE and sidecar match signed ZIP.'
    $archiveOutput = Join-Path $root 'archive-output'
    $archiveArguments = @{
        BuyerDirectory = $buyerOutput
        SellerDirectory = $sellerOutput
        OutputDirectory = $archiveOutput
        SourceSha = $sourceSha
        ProductId = $productId
        Version = '2.0.0'
        SellerVersion = '0.1.0'
        SourceRunId = $sourceRunId
        SourceRunAttempt = $sourceRunAttempt
        SourceArtifactId = $artifactId
        SourceArtifactDigest = $artifactDigest
        CoordinatorSha = $coordinatorSha
        CandidateIndexSha256 = $indexSha
        LicenseKeyringFingerprint = $credentials.HEAT3_LICENSE_KEYRING_FINGERPRINT
        BuyerArtifactKeyFingerprint = $credentials.HEAT3_BUYER_ARTIFACT_FINGERPRINT
        SellerArtifactKeyFingerprint = $credentials.HEAT3_SELLER_ARTIFACT_FINGERPRINT
        UpdateKeyringFingerprint = $credentials.HEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT
        UpdateManifestKeyId = $credentials.HEAT3_UPDATE_PRIMARY_KEY_ID
        BuyerRepository = 'Snidget-lab/releases'
        BuyerReleaseUrl = 'https://github.com/Snidget-lab/releases/releases/'
    }
    $privateArchiveRejectedFixture = $false
    try { & (Join-Path $releaseRoot 'prepare-private-archive.ps1') @archiveArguments | Out-Null }
    catch {
        if ($_.Exception.Message -cne 'Reserved fixture Product ID requires fixture-only local archive preparation, and vice versa.') { throw }
        $privateArchiveRejectedFixture = $true
    }
    if (-not $privateArchiveRejectedFixture -or (Test-Path -LiteralPath $archiveOutput)) {
        throw 'Fixture-only composer output must be rejected before private archive creation.'
    }
    $updateVerify = @('verify', '--msi', (Join-Path $buyerOutput 'heat3_povorotnik-2.0.0.msi'),
        '--manifest', (Join-Path $buyerOutput 'update-manifest-v1.json'), '--product-id', $productId,
        '--version', '2.0.0', '--repository', 'Snidget-lab/releases', '--keyring', $credentials.HEAT3_UPDATE_PUBLIC_KEYRING,
        '--keyring-fingerprint', $credentials.HEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT,
        '--primary-key-id', $credentials.HEAT3_UPDATE_PRIMARY_KEY_ID,
        '--allowed-url-rules', 'github.com|/Snidget-lab/releases/releases/')
    & $updateSigner @updateVerify | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Final synthetic buyer update manifest verification failed.' }
    # Local-only assembly retains fixture_only=true in both provenance
    # files. No real private release is created or fetched.
    & (Join-Path $releaseRoot 'prepare-private-archive.ps1') @archiveArguments -FixtureOnly | Out-Null
    $archiveIndexPath = Join-Path $archiveOutput 'archive-index.json'
    $archiveSignaturePath = Join-Path $archiveOutput 'archive-index.sig.json'
    # Composer intentionally clears signing material when it exits. Restore
    # only this fixture's already-generated key for the distinct index signing
    # step, then erase it again before archive verification or publication.
    if ([Environment]::GetEnvironmentVariable('HEAT3_UPDATE_SIGNING_SEED', 'Process')) {
        throw 'Composer did not clear the update signing seed.'
    }
    try {
        Set-ProcessEnvironment 'HEAT3_UPDATE_SIGNING_SEED' $credentials.HEAT3_UPDATE_SIGNING_SEED
        & $updateSigner sign-archive-index --index $archiveIndexPath --signature $archiveSignaturePath `
            --product-id $productId --version '2.0.0' --repository 'Snidget-lab/releases' `
            --keyring $credentials.HEAT3_UPDATE_PUBLIC_KEYRING --keyring-fingerprint $credentials.HEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT `
            --primary-key-id $credentials.HEAT3_UPDATE_PRIMARY_KEY_ID --allowed-url-rules 'github.com|/Snidget-lab/releases/releases/' `
            --signing-seed-env 'HEAT3_UPDATE_SIGNING_SEED' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture archive index signing failed.' }
    } finally { Set-ProcessEnvironment 'HEAT3_UPDATE_SIGNING_SEED' $null }
    $archiveIndex = Get-Content -LiteralPath $archiveIndexPath -Raw | ConvertFrom-Json
    $buyerBundle = @($archiveIndex.bundles | Where-Object product_profile -CEQ 'buyer')
    $sellerBundle = @($archiveIndex.bundles | Where-Object product_profile -CEQ 'seller')
    if ($buyerBundle.Count -ne 1 -or $sellerBundle.Count -ne 1) { throw 'Fixture archive does not contain both profile bundles.' }

    $uploadRejected = $false
    try {
        & (Join-Path $releaseRoot 'publish-private-archive.ps1') -ArchiveDirectory $archiveOutput `
            -LicenseKeyringFingerprint $credentials.HEAT3_LICENSE_KEYRING_FINGERPRINT `
            -BuyerArtifactKeyFingerprint $credentials.HEAT3_BUYER_ARTIFACT_FINGERPRINT `
            -SellerArtifactKeyFingerprint $credentials.HEAT3_SELLER_ARTIFACT_FINGERPRINT `
            -UpdateKeyringFingerprint $credentials.HEAT3_UPDATE_PUBLIC_KEYRING_FINGERPRINT `
            -UpdateManifestKeyId $credentials.HEAT3_UPDATE_PRIMARY_KEY_ID `
            -BuyerRepository 'Snidget-lab/releases' -BuyerReleaseUrl 'https://github.com/Snidget-lab/releases/releases/' `
            -UpdatePublicKeyring $credentials.HEAT3_UPDATE_PUBLIC_KEYRING -UpdateManifestSignerPath $updateSigner `
            -LocalValidationOnly | Out-Null
    } catch {
        if ($_.Exception.Message -cne 'Reserved fixture Product ID cannot enter the private production archive uploader.') { throw }
        $uploadRejected = $true
    }
    if (-not $uploadRejected) { throw 'Fixture archive reached production uploader admission.' }
    # Retain exact fixture bytes across the authorization boundary. Only
    # already-produced packages, the signed archive and public verification
    # material are copied. The fixture credentials and PFX never leave root.
    New-Item -ItemType Directory -Path $handoff -ErrorAction Stop | Out-Null
    foreach ($pair in @(
        @{ Source = $buyerOutput; Name = 'buyer' },
        @{ Source = $archiveOutput; Name = 'archive' }
    )) {
        $dest = Join-Path $handoff $pair.Name
        New-Item -ItemType Directory -Path $dest -ErrorAction Stop | Out-Null
        foreach ($file in @(Get-ChildItem -LiteralPath $pair.Source -Force)) {
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Fixture handoff inventory is not flat and regular.'
            }
            $copy = Join-Path $dest $file.Name
            Copy-Item -LiteralPath $file.FullName -Destination $copy -ErrorAction Stop
            if ((Get-Sha256 $copy) -cne (Get-Sha256 $file.FullName)) {
                throw 'Fixture handoff changed original package or archive bytes.'
            }
        }
    }
    [IO.File]::WriteAllText((Join-Path $handoff 'update-public-keyring.txt'),
        $credentials.HEAT3_UPDATE_PUBLIC_KEYRING, [Text.UTF8Encoding]::new($false))
    Write-Output 'PASS: signed fixture archive handed off with exact bytes and public verification material only.'
    if (-not $splitHandoff) {
        & (Join-Path $releaseRoot 'test-buyer-publisher.ps1') -ComposerHandoffDirectory $handoff -WixRoot $WixRoot
        Write-Output 'PASS: signed composer MSI and ZIP survived local fixture-only archive assembly, signed index, mock download and publication with byte continuity; production uploader refused fixture.'
    }

} finally {
    foreach ($name in $environmentNames) { Set-ProcessEnvironment $name $originalValues[$name] }
    foreach ($certificate in $script:Certificates) {
        $storePath = "Cert:\CurrentUser\My\$($certificate.Thumbprint)"
        if (Test-Path -LiteralPath $storePath) { Remove-Item -LiteralPath $storePath -Force }
        $certificate.Dispose()
    }
    if (Test-Path -LiteralPath $root) {
        $resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $root).Path)
        if (-not $resolved.StartsWith($tempRoot + $prefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a composer fixture outside its owned temp prefix.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    }
}
