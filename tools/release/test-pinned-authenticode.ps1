param([string]$WixRoot = $env:WIX)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Pinned Authenticode fixtures require Windows.'
}
$prefix = 'heat3-pinned-authenticode-test-'
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
$root = [IO.Path]::GetFullPath((Join-Path $tempRoot ($prefix + [guid]::NewGuid().ToString('N'))))
if (-not $root.StartsWith($tempRoot + $prefix, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $root)) {
    throw 'Could not allocate an owned Authenticode fixture directory.'
}

$script = Join-Path $PSScriptRoot 'sign-authenticode.ps1'
$packageBuilder = Join-Path $PSScriptRoot 'build-product-packages.ps1'
$certificates = [Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
$originalValues = @{}
$envNames = @(
    'HEAT3_CODESIGN_SELF_SIGNED', 'HEAT3_CODESIGN_CERT_SHA256',
    'HEAT3_CODESIGN_CERT_BASE64', 'HEAT3_CODESIGN_CERT_PASSWORD',
    'HEAT_LICENSE_MANAGER_CODESIGN_SELF_SIGNED', 'HEAT_LICENSE_MANAGER_CODESIGN_CERT_SHA256',
    'HEAT_LICENSE_MANAGER_CODESIGN_CERT_BASE64', 'HEAT_LICENSE_MANAGER_CODESIGN_CERT_PASSWORD'
)
foreach ($name in $envNames) { $originalValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function New-PeFixture([string]$OutputPath) {
    $script:fixtureExecutable = Join-Path $root 'fixture-template.exe'
    if (-not (Test-Path -LiteralPath $script:fixtureExecutable)) {
        $compiler = Join-Path $root 'compile-fixture.ps1'
        $source = Join-Path $root 'Fixture.cs'
        $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $windowsPowerShell)) {
            throw 'Windows PowerShell is required to compile the temporary PE signing fixture.'
        }
        Set-Content -LiteralPath $source -Encoding ASCII -Value @'
public static class Heat3AuthenticodeFixture {
    public static int Main(string[] args) { return 0; }
}
'@
        Set-Content -LiteralPath $compiler -Encoding ASCII -Value @'
param([string]$Source, [string]$Output)
$parameters = [System.CodeDom.Compiler.CompilerParameters]::new()
$parameters.CompilerOptions = '/platform:x64'
$parameters.OutputAssembly = $Output
$parameters.GenerateExecutable = $true
Add-Type -Path $Source -CompilerParameters $parameters
'@
        & $windowsPowerShell -NoLogo -NoProfile -NonInteractive -File $compiler $source $script:fixtureExecutable
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $script:fixtureExecutable)) {
            throw "Windows PowerShell could not compile the temporary PE signing fixture (exit $LASTEXITCODE)."
        }
    }
    Copy-Item -LiteralPath $script:fixtureExecutable -Destination $OutputPath
}

function New-FixtureCertificate([string]$Profile) {
    $subject = "CN=HEAT3 temporary $Profile fixture"
    $certificate = New-SelfSignedCertificate -Subject $subject -Type CodeSigningCert `
        -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048 `
        -HashAlgorithm SHA256 -KeyUsage DigitalSignature -NotAfter (Get-Date).AddDays(2)
    $certificates.Add($certificate)
    $passwordText = [guid]::NewGuid().ToString('N')
    $password = ConvertTo-SecureString $passwordText -AsPlainText -Force
    $pfxPath = Join-Path $root "$Profile-fixture.pfx"
    Export-PfxCertificate -Cert $certificate -FilePath $pfxPath -Password $password -ChainOption EndEntityCertOnly | Out-Null
    $pfxBytes = [IO.File]::ReadAllBytes($pfxPath)
    try { $encoded = [Convert]::ToBase64String($pfxBytes) }
    finally {
        [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
        Remove-Item -LiteralPath $pfxPath -Force
    }
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData)).ToLowerInvariant()
    $prefix = if ($Profile -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
    [Environment]::SetEnvironmentVariable("${prefix}_SELF_SIGNED", '1', 'Process')
    [Environment]::SetEnvironmentVariable("${prefix}_CERT_SHA256", $hash, 'Process')
    [Environment]::SetEnvironmentVariable("${prefix}_CERT_BASE64", $encoded, 'Process')
    [Environment]::SetEnvironmentVariable("${prefix}_CERT_PASSWORD", $passwordText, 'Process')
    return [pscustomobject]@{
        Certificate = $certificate; Fingerprint = $hash; Prefix = $prefix
        PfxBase64 = $encoded; Password = $passwordText
    }
}

function Assert-Rejected([scriptblock]$Action, [string]$Description) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw "Expected Authenticode fixture to reject: $Description" }
    Write-Output "REJECTED as expected: $Description"
}

try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $inputs = Join-Path $root 'inputs'
    $buyer = Join-Path $inputs 'buyer'
    $seller = Join-Path $inputs 'seller'
    $outputs = Join-Path $root 'outputs'
    $buyerOutput = Join-Path $outputs 'buyer'
    $sellerOutput = Join-Path $outputs 'seller'
    New-Item -ItemType Directory -Path $buyer,$seller,$outputs | Out-Null

    $buyerExe = Join-Path $buyer 'heat3_povorotnik.exe'
    $buyerSidecar = "$buyerExe.integrity"
    $buyerHelper = Join-Path $buyer 'heat-update-helper.exe'
    $sellerExe = Join-Path $seller 'heat-license-manager.exe'
    $sellerSidecar = "$sellerExe.integrity"
    New-PeFixture $buyerExe
    New-PeFixture $buyerHelper
    New-PeFixture $sellerExe
    [IO.File]::WriteAllText($buyerSidecar, 'synthetic buyer integrity sidecar')
    [IO.File]::WriteAllText($sellerSidecar, 'synthetic seller integrity sidecar')

    $buyerCert = New-FixtureCertificate 'buyer'
    & $script -Application buyer -Action Sign -Files @($buyerExe, $buyerHelper)

    $sellerCert = New-FixtureCertificate 'seller'
    & $script -Application seller -Action Sign -Files @($sellerExe)

    & $packageBuilder -BuyerExecutable $buyerExe -BuyerIntegrity $buyerSidecar `
        -BuyerUpdateHelper $buyerHelper -SellerExecutable $sellerExe -SellerIntegrity $sellerSidecar `
        -BuyerOutputDirectory $buyerOutput -SellerOutputDirectory $sellerOutput `
        -BuyerVersion '2.0.0' -SellerVersion '0.1.0' -ArchiveDate '20261209' -WixRoot $WixRoot | Out-Null

    $buyerMsi = Join-Path $buyerOutput 'heat3_povorotnik-2.0.0.msi'
    $buyerZip = Join-Path $buyerOutput 'heat3_povorotnik-2.0.0-20261209.zip'
    $sellerMsi = Join-Path $sellerOutput 'heat-license-manager-0.1.0.msi'
    $sellerZip = Join-Path $sellerOutput 'heat-license-manager-0.1.0-20261209.zip'

    [Environment]::SetEnvironmentVariable("$($buyerCert.Prefix)_CERT_BASE64", $buyerCert.PfxBase64, 'Process')
    [Environment]::SetEnvironmentVariable("$($buyerCert.Prefix)_CERT_PASSWORD", $buyerCert.Password, 'Process')
    & $script -Application buyer -Action Sign -Files @($buyerMsi)
    & $script -Application buyer -Action Verify -Files @($buyerExe, $buyerHelper, $buyerMsi)
    [Environment]::SetEnvironmentVariable("$($sellerCert.Prefix)_CERT_BASE64", $sellerCert.PfxBase64, 'Process')
    [Environment]::SetEnvironmentVariable("$($sellerCert.Prefix)_CERT_PASSWORD", $sellerCert.Password, 'Process')
    & $script -Application seller -Action Sign -Files @($sellerMsi)
    & $script -Application seller -Action Verify -Files @($sellerExe, $sellerMsi)

    [Environment]::SetEnvironmentVariable("$($buyerCert.Prefix)_CERT_BASE64", $buyerCert.PfxBase64, 'Process')
    [Environment]::SetEnvironmentVariable("$($buyerCert.Prefix)_CERT_PASSWORD", $buyerCert.Password, 'Process')
    Assert-Rejected { & $script -Application buyer -Action Sign -Files @($buyerMsi) } 'refuse to overwrite an existing signature'
    $badPin = '0' * 64
    [Environment]::SetEnvironmentVariable("$($buyerCert.Prefix)_CERT_SHA256", $badPin, 'Process')
    Assert-Rejected { & $script -Application buyer -Action Verify -Files @($buyerMsi) } 'reject a nonmatching certificate pin'
    [Environment]::SetEnvironmentVariable("$($buyerCert.Prefix)_CERT_SHA256", $buyerCert.Fingerprint, 'Process')

    $tampered = Join-Path $root 'tampered.exe'
    Copy-Item -LiteralPath $buyerExe -Destination $tampered
    $bytes = [IO.File]::ReadAllBytes($tampered)
    $bytes[0x210] = $bytes[0x210] -bxor 0x20
    [IO.File]::WriteAllBytes($tampered, $bytes)
    Assert-Rejected { & $script -Application buyer -Action Verify -Files @($tampered) } 'reject changed PE bytes'

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($spec in @(
        [pscustomobject]@{ Path = $buyerZip; App = 'buyer'; Pin = $buyerCert.Fingerprint },
        [pscustomobject]@{ Path = $sellerZip; App = 'seller'; Pin = $sellerCert.Fingerprint }
    )) {
        $zip = [IO.Compression.ZipFile]::OpenRead($spec.Path)
        try {
            $exeEntry = @($zip.Entries | Where-Object { $_.FullName.EndsWith('.exe', [StringComparison]::Ordinal) })
            if ($exeEntry.Count -ne 1 -or $exeEntry[0].Length -le 0 -or $exeEntry[0].Length -gt 536870912) {
                throw 'Signed ZIP fixture must contain exactly one bounded application executable.'
            }
            $extract = Join-Path $root ("zip-" + $spec.App + '.exe')
            $stream = $exeEntry[0].Open()
            try {
                $output = [IO.File]::Open($extract, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try { $stream.CopyTo($output) } finally { $output.Dispose() }
            } finally { $stream.Dispose() }
            $envPinName = if ($spec.App -ceq 'buyer') { 'HEAT3_CODESIGN_CERT_SHA256' } else { 'HEAT_LICENSE_MANAGER_CODESIGN_CERT_SHA256' }
            [Environment]::SetEnvironmentVariable($envPinName, $spec.Pin, 'Process')
            & $script -Application $spec.App -Action Verify -Files @($extract)
        } finally { $zip.Dispose() }
    }

    Write-Output 'PASS: pinned self-signed Authenticode validated buyer/seller PE, MSI, and ZIP-contained executables; no trust store was modified.'
} finally {
    foreach ($name in $envNames) { [Environment]::SetEnvironmentVariable($name, $originalValues[$name], 'Process') }
    foreach ($certificate in $certificates) {
        $thumbprint = $certificate.Thumbprint
        $certificate.Dispose()
        $storePath = "Cert:\CurrentUser\My\$thumbprint"
        if (Test-Path -LiteralPath $storePath) { Remove-Item -LiteralPath $storePath -Force }
    }
    if (Test-Path -LiteralPath $root) {
        $resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $root).Path)
        if (-not $resolved.StartsWith($tempRoot + $prefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove Authenticode diagnostics outside their owned temp prefix.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
