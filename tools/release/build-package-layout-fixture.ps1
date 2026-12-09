param(
    [Parameter(Mandatory = $true)][string]$BuyerExecutable,
    [Parameter(Mandatory = $true)][string]$BuyerIntegrity,
    [Parameter(Mandatory = $true)][string]$BuyerUpdateHelper,
    [Parameter(Mandatory = $true)][string]$SellerExecutable,
    [Parameter(Mandatory = $true)][string]$SellerIntegrity,
    [Parameter(Mandatory = $true)][string]$BuyerOutputDirectory,
    [Parameter(Mandatory = $true)][string]$SellerOutputDirectory,
    [Parameter(Mandatory = $true)][string]$BuyerVersion,
    [Parameter(Mandatory = $true)][string]$SellerVersion,
    [string]$ArchiveDate = (Get-Date -Format 'yyyyMMdd'),
    [string]$WixRoot = $env:WIX
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'The package-layout fixture requires Windows Installer tooling.'
}
if ($BuyerVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
    $SellerVersion -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
    $ArchiveDate -cnotmatch '^[0-9]{8}$') {
    throw 'Fixture versions or archive date are not canonical.'
}

$toolCandidates = @(
    $WixRoot,
    (Join-Path $env:LOCALAPPDATA 'Programs\WiX Toolset v3.14.1'),
    'C:\Program Files (x86)\WiX Toolset v3.14',
    'C:\Program Files\WiX Toolset v3.14'
) | Where-Object { $_ }
$wix = $null
foreach ($candidate in $toolCandidates) {
    foreach ($root in @($candidate, (Join-Path $candidate 'bin'))) {
        $candle = Join-Path $root 'candle.exe'
        $light = Join-Path $root 'light.exe'
        $dark = Join-Path $root 'dark.exe'
        $extension = Join-Path $root 'WixUIExtension.dll'
        if (-not ((Test-Path -LiteralPath $candle -PathType Leaf) -and
                (Test-Path -LiteralPath $light -PathType Leaf) -and
                (Test-Path -LiteralPath $dark -PathType Leaf) -and
                (Test-Path -LiteralPath $extension -PathType Leaf))) { continue }
        $versions = @($candle, $light, $dark, $extension) | ForEach-Object {
            [Diagnostics.FileVersionInfo]::GetVersionInfo($_).ProductVersion
        }
        if (@($versions | Where-Object { $_ -notmatch '^3\.14\.1(?:\.|$)' }).Count -gt 0) { continue }
        $wix = [pscustomobject]@{ Candle = $candle; Light = $light; Dark = $dark; Extension = $extension }
        break
    }
    if ($wix) { break }
}
if (-not $wix) { throw 'Pinned WiX Toolset 3.14.1 compiler, linker, decompiler, and UI extension are required.' }

function Resolve-FixtureFile([string]$Path, [string]$Name) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0) {
        throw "$Name must be a non-empty regular fixture file."
    }
    return [IO.Path]::GetFullPath($item.FullName)
}

function Resolve-EmptyOutput([string]$Path, [string]$Role) {
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            @(Get-ChildItem -LiteralPath $full -Force).Count -ne 0) {
            throw "$Role fixture output must be an empty real directory."
        }
    } else {
        New-Item -ItemType Directory -Path $full | Out-Null
    }
    return $full
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-SeparatePaths([string[]]$Inputs, [string[]]$Outputs) {
    foreach ($input in $Inputs) {
        foreach ($output in $Outputs) {
            $prefix = [IO.Path]::GetFullPath($input).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
            $out = [IO.Path]::GetFullPath($output).TrimEnd('\', '/')
            if ($out.Equals($input, [StringComparison]::OrdinalIgnoreCase) -or
                $out.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
                [IO.Path]::GetFullPath($input).StartsWith($out + [IO.Path]::DirectorySeparatorChar,
                    [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Fixture inputs and output directories must not overlap.'
            }
        }
    }
}

function Invoke-WixPackage([object]$Profile, [string]$OutputPath, [string]$BuildDirectory) {
    New-Item -ItemType Directory -Path $BuildDirectory -Force | Out-Null
    $wixObject = Join-Path $BuildDirectory 'heat3-package-layout.wixobj'
    $args = @(
        '-arch', 'x64',
        "-dProductName=$($Profile.Name)",
        "-dProductVersion=$($Profile.Version)",
        "-dProductUpgradeCode=$($Profile.UpgradeCode)",
        "-dInstallDirectoryName=$($Profile.InstallDirectory)",
        "-dProductExe=$($Profile.Executable)",
        "-dProductIntegrity=$($Profile.Integrity)",
        "-dProductExeName=$($Profile.ExecutableName)",
        '-ext', $wix.Extension,
        '-out', "$BuildDirectory\",
        (Join-Path $PSScriptRoot 'heat3-package-layout.wxs')
    )
    if ($Profile.UpdateHelper) { $args += "-dProductUpdateHelper=$($Profile.UpdateHelper)" }
    & $wix.Candle @args 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wixObject -PathType Leaf)) {
        throw "WiX candle failed to compile the $($Profile.Role) package layout."
    }
    & $wix.Light -spdb -ext $wix.Extension '-cultures:ru-RU' -out $OutputPath $wixObject 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutputPath -PathType Leaf)) {
        throw "WiX light failed to link the $($Profile.Role) MSI."
    }
}

function Assert-MsiPayload([string]$MsiPath, [object[]]$ExpectedFiles, [string]$BuildDirectory) {
    $exportRoot = Join-Path $BuildDirectory 'extract'
    $decompiled = Join-Path $BuildDirectory 'decompiled.wxs'
    New-Item -ItemType Directory -Path $exportRoot -Force | Out-Null
    & $wix.Dark -nologo -x $exportRoot -out $decompiled $MsiPath 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "WiX dark could not inspect '$([IO.Path]::GetFileName($MsiPath))'." }
    foreach ($expected in $ExpectedFiles) {
        $exported = Join-Path (Join-Path $exportRoot 'File') $expected.Id
        if (-not (Test-Path -LiteralPath $exported -PathType Leaf) -or
            (Get-Item -LiteralPath $exported).Length -ne (Get-Item -LiteralPath $expected.Path).Length -or
            (Get-Sha256 $exported) -cne (Get-Sha256 $expected.Path)) {
            throw "MSI payload '$($expected.Id)' differs from its isolated fixture input."
        }
    }
    $actualExportNames = @(Get-ChildItem -LiteralPath (Join-Path $exportRoot 'File') -File | ForEach-Object Name | Sort-Object)
    $expectedIds = @($ExpectedFiles | ForEach-Object Id | Sort-Object)
    if ($actualExportNames.Count -ne $expectedIds.Count -or
        @(Compare-Object -ReferenceObject $expectedIds -DifferenceObject $actualExportNames).Count -gt 0) {
        throw 'MSI contains a file outside its buyer/seller payload allowlist.'
    }
}

$buyerExecutable = Resolve-FixtureFile $BuyerExecutable 'Buyer executable'
$buyerIntegrity = Resolve-FixtureFile $BuyerIntegrity 'Buyer integrity sidecar'
$buyerHelper = Resolve-FixtureFile $BuyerUpdateHelper 'Buyer update helper'
$sellerExecutable = Resolve-FixtureFile $SellerExecutable 'Seller executable'
$sellerIntegrity = Resolve-FixtureFile $SellerIntegrity 'Seller integrity sidecar'
$buyerOutput = Resolve-EmptyOutput $BuyerOutputDirectory 'Buyer'
$sellerOutput = Resolve-EmptyOutput $SellerOutputDirectory 'Seller'
Assert-SeparatePaths -Inputs @($buyerExecutable, $buyerIntegrity, $buyerHelper, $sellerExecutable, $sellerIntegrity) `
    -Outputs @($buyerOutput, $sellerOutput)
if ($buyerOutput.Equals($sellerOutput, [StringComparison]::OrdinalIgnoreCase) -or
    $buyerOutput.StartsWith($sellerOutput + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or
    $sellerOutput.StartsWith($buyerOutput + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Buyer and seller fixture outputs must be separate.'
}

$buildPrefix = 'heat3-package-layout-build-'
$buildRoot = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) ($buildPrefix + [guid]::NewGuid().ToString('N'))))
if (-not $buildRoot.StartsWith([IO.Path]::GetTempPath().TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar + $buildPrefix,
        [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $buildRoot)) {
    throw 'Could not allocate an owned temporary WiX build directory.'
}

try {
    New-Item -ItemType Directory -Path $buildRoot | Out-Null
    $buyerMsiName = "heat3_povorotnik-$BuyerVersion.msi"
    $sellerMsiName = "heat-license-manager-$SellerVersion.msi"
    $buyerZipName = "heat3_povorotnik-$BuyerVersion-$ArchiveDate.zip"
    $sellerZipName = "heat-license-manager-$SellerVersion-$ArchiveDate.zip"
    $buyerMsi = Join-Path $buyerOutput $buyerMsiName
    $sellerMsi = Join-Path $sellerOutput $sellerMsiName
    $buyerZip = Join-Path $buyerOutput $buyerZipName
    $sellerZip = Join-Path $sellerOutput $sellerZipName

    $buyerProfile = [pscustomobject]@{
        Role = 'buyer'; Name = 'HEAT Помощник'; Version = $BuyerVersion
        UpgradeCode = 'D5A2E3B1-7C84-4F2A-9B61-3E0D8C4A1F57'
        InstallDirectory = 'HEAT3 Povorotnik'; Executable = $buyerExecutable
        Integrity = $buyerIntegrity; ExecutableName = 'heat3_povorotnik.exe'; UpdateHelper = $buyerHelper
    }
    $sellerProfile = [pscustomobject]@{
        Role = 'seller'; Name = 'HEAT Toolkit License Manager'; Version = $SellerVersion
        UpgradeCode = '8C934DEF-4168-40C1-B449-F9E97B262C57'
        InstallDirectory = 'HEAT Toolkit License Manager'; Executable = $sellerExecutable
        Integrity = $sellerIntegrity; ExecutableName = 'heat-license-manager.exe'; UpdateHelper = $null
    }

    Invoke-WixPackage $buyerProfile $buyerMsi (Join-Path $buildRoot 'buyer')
    Invoke-WixPackage $sellerProfile $sellerMsi (Join-Path $buildRoot 'seller')
    Assert-MsiPayload $buyerMsi @(
        [pscustomobject]@{ Id = 'product_exe'; Path = $buyerExecutable },
        [pscustomobject]@{ Id = 'product_integrity'; Path = $buyerIntegrity },
        [pscustomobject]@{ Id = 'product_update_helper'; Path = $buyerHelper }
    ) (Join-Path $buildRoot 'buyer-inspection')
    Assert-MsiPayload $sellerMsi @(
        [pscustomobject]@{ Id = 'product_exe'; Path = $sellerExecutable },
        [pscustomobject]@{ Id = 'product_integrity'; Path = $sellerIntegrity }
    ) (Join-Path $buildRoot 'seller-inspection')

    Compress-Archive -LiteralPath @($buyerExecutable, $buyerIntegrity) -DestinationPath $buyerZip -CompressionLevel Optimal
    Compress-Archive -LiteralPath @($sellerExecutable, $sellerIntegrity) -DestinationPath $sellerZip -CompressionLevel Optimal
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $expectedZips = @(
        [pscustomobject]@{
            Path = $buyerZip
            Entries = @(
                [pscustomobject]@{ Name = 'heat3_povorotnik.exe'; Path = $buyerExecutable },
                [pscustomobject]@{ Name = 'heat3_povorotnik.exe.integrity'; Path = $buyerIntegrity }
            )
        },
        [pscustomobject]@{
            Path = $sellerZip
            Entries = @(
                [pscustomobject]@{ Name = 'heat-license-manager.exe'; Path = $sellerExecutable },
                [pscustomobject]@{ Name = 'heat-license-manager.exe.integrity'; Path = $sellerIntegrity }
            )
        }
    )
    foreach ($spec in $expectedZips) {
        $zip = [IO.Compression.ZipFile]::OpenRead($spec.Path)
        try {
            $actual = @($zip.Entries | ForEach-Object FullName | Sort-Object)
            $expected = @($spec.Entries | ForEach-Object Name | Sort-Object)
            if ($actual.Count -ne $expected.Count -or
                @(Compare-Object -ReferenceObject $expected -DifferenceObject $actual).Count -gt 0) {
                throw "ZIP '$([IO.Path]::GetFileName($spec.Path))' violates its buyer/seller allowlist."
            }
            foreach ($expectedEntry in $spec.Entries) {
                $entry = @($zip.Entries | Where-Object FullName -CEQ $expectedEntry.Name)[0]
                $stream = $entry.Open()
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $digest = [Convert]::ToHexString($sha.ComputeHash($stream)).ToLowerInvariant() }
                finally { $sha.Dispose(); $stream.Dispose() }
                if ($entry.Length -ne (Get-Item -LiteralPath $expectedEntry.Path).Length -or
                    $digest -cne (Get-Sha256 $expectedEntry.Path)) {
                    throw "ZIP entry '$($expectedEntry.Name)' differs from its isolated fixture input."
                }
            }
        } finally { $zip.Dispose() }
    }
    Write-Output "Built isolated MSI/ZIP package-layout fixtures with WiX 3.14.1; buyer payload=3 files, seller payload=2 files. No signing, provenance, network, or release action was performed."
} finally {
    if (Test-Path -LiteralPath $buildRoot) {
        $resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $buildRoot).Path)
        $expectedPrefix = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') +
            [IO.Path]::DirectorySeparatorChar + $buildPrefix
        if (-not $resolved.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a temporary directory outside the package-layout build prefix.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    }
}
