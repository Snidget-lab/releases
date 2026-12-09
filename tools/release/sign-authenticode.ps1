param(
    [Parameter(Mandatory = $true)][ValidateSet('buyer', 'seller')][string]$Application,
    [Parameter(Mandatory = $true)][ValidateSet('Sign', 'Verify')][string]$Action,
    [Parameter(Mandatory = $true)][string[]]$Files
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Pinned Authenticode operations require Windows.'
}
if (-not ('HeatRelease.PinnedAuthenticode' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'PinnedAuthenticode.cs')
}

$prefix = if ($Application -ceq 'buyer') { 'HEAT3_CODESIGN' } else { 'HEAT_LICENSE_MANAGER_CODESIGN' }
$policy = [Environment]::GetEnvironmentVariable("${prefix}_SELF_SIGNED", 'Process')
$pin = [Environment]::GetEnvironmentVariable("${prefix}_CERT_SHA256", 'Process')
if ($policy -cne '1' -or $pin -cnotmatch '^[0-9a-f]{64}$') {
    throw "$Application pinned self-signed Authenticode policy and certificate SHA-256 pin are required."
}

$certificate = $null
$pfxBytes = $null
try {
    if ($Action -ceq 'Sign') {
        $pfxBase64 = [Environment]::GetEnvironmentVariable("${prefix}_CERT_BASE64", 'Process')
        $pfxPassword = [Environment]::GetEnvironmentVariable("${prefix}_CERT_PASSWORD", 'Process')
        if ([string]::IsNullOrWhiteSpace($pfxBase64) -or [string]::IsNullOrWhiteSpace($pfxPassword) -or
            $pfxBase64.Length -gt 87384) {
            throw "$Application signing certificate is missing or exceeds the supported size."
        }
        try { $pfxBytes = [Convert]::FromBase64String($pfxBase64) }
        catch { throw "$Application signing certificate encoding is invalid." }
        if ($pfxBytes.Length -lt 9 -or $pfxBytes.Length -gt 65536) {
            throw "$Application signing certificate size is outside the supported bound."
        }
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $pfxBytes,
            $pfxPassword,
            [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        )
        if (-not $certificate.HasPrivateKey -or
            [HeatRelease.PinnedAuthenticode]::Fingerprint($certificate) -cne $pin) {
            throw "$Application signing certificate does not match the independently pinned public certificate."
        }
        $hasCodeSigningEku = $false
        foreach ($extension in $certificate.Extensions) {
            if ($extension -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                foreach ($oid in $extension.EnhancedKeyUsages) {
                    if ($oid.Value -ceq '1.3.6.1.5.5.7.3.3') { $hasCodeSigningEku = $true }
                }
            }
        }
        if (-not $hasCodeSigningEku) { throw 'Pinned certificate does not grant code-signing use.' }
    }

    $resolvedFiles = [Collections.Generic.List[string]]::new()
    $seenFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Files) {
        if (-not [IO.Path]::IsPathRooted($path)) { throw 'Authenticode input paths must be absolute.' }
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Length -le 0 -or $item.Length -gt 536870912) {
            throw 'Authenticode input must be a non-empty, bounded regular file.'
        }
        $fullPath = [IO.Path]::GetFullPath($item.FullName)
        if (-not $seenFiles.Add($fullPath)) { throw 'Authenticode input paths must be unique.' }
        $resolvedFiles.Add($fullPath)
    }
    if ($resolvedFiles.Count -lt 1 -or $resolvedFiles.Count -gt 8) {
        throw 'Authenticode accepts one through eight files per profile operation.'
    }

    foreach ($path in $resolvedFiles) {
        if ($Action -ceq 'Sign') {
            $prior = Get-AuthenticodeSignature -LiteralPath $path
            if ($null -ne $prior.SignerCertificate -or $prior.Status -cne 'NotSigned') {
                throw "Refusing to overwrite an existing or malformed Authenticode signature: $([IO.Path]::GetFileName($path))"
            }
            $signResult = Set-AuthenticodeSignature -LiteralPath $path -Certificate $certificate -HashAlgorithm SHA256
            if ($null -eq $signResult.SignerCertificate) {
                throw "Set-AuthenticodeSignature returned no signer ($($signResult.Status)): $($signResult.StatusMessage)"
            }
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($null -eq $signature.SignerCertificate) {
            throw "Authenticode signing result has no signer certificate ($($signature.Status)): $($signature.StatusMessage)"
        }
        [HeatRelease.PinnedAuthenticode]::Verify($path, $signature.SignerCertificate, $pin)
    }
    Write-Output "Pinned $Application Authenticode $($Action.ToLowerInvariant()) passed for $($resolvedFiles.Count) files."
} finally {
    if ($pfxBytes) { [Array]::Clear($pfxBytes, 0, $pfxBytes.Length) }
    if ($certificate) { $certificate.Dispose() }
    [Environment]::SetEnvironmentVariable("${prefix}_CERT_BASE64", $null, 'Process')
    [Environment]::SetEnvironmentVariable("${prefix}_CERT_PASSWORD", $null, 'Process')
}
