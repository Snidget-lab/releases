param([string]$WixRoot = $env:WIX)

$ErrorActionPreference = 'Stop'
$prefix = 'heat3-package-layout-test-'
$root = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) ($prefix + [guid]::NewGuid().ToString('N'))))
if (-not $root.StartsWith([IO.Path]::GetTempPath().TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar + $prefix,
        [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $root)) {
    throw 'Could not allocate an owned package-layout fixture directory.'
}
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $inputs = Join-Path $root 'inputs'
    $buyer = Join-Path $inputs 'buyer'
    $seller = Join-Path $inputs 'seller'
    $outputs = Join-Path $root 'outputs'
    $buyerOutput = Join-Path $outputs 'buyer'
    $sellerOutput = Join-Path $outputs 'seller'
    New-Item -ItemType Directory -Path $buyer -Force | Out-Null
    New-Item -ItemType Directory -Path $seller -Force | Out-Null
    New-Item -ItemType Directory -Path $outputs -Force | Out-Null
    $payloads = @{
        (Join-Path $buyer 'heat3_povorotnik.exe') = [Text.Encoding]::UTF8.GetBytes('synthetic buyer executable bytes')
        (Join-Path $buyer 'heat3_povorotnik.exe.integrity') = [Text.Encoding]::UTF8.GetBytes('synthetic buyer integrity sidecar')
        (Join-Path $buyer 'heat-update-helper.exe') = [Text.Encoding]::UTF8.GetBytes('synthetic buyer update helper bytes')
        (Join-Path $seller 'heat-license-manager.exe') = [Text.Encoding]::UTF8.GetBytes('synthetic seller executable bytes')
        (Join-Path $seller 'heat-license-manager.exe.integrity') = [Text.Encoding]::UTF8.GetBytes('synthetic seller integrity sidecar')
    }
    foreach ($path in $payloads.Keys) { [IO.File]::WriteAllBytes($path, $payloads[$path]) }

    & (Join-Path $PSScriptRoot 'build-package-layout-fixture.ps1') `
        -BuyerExecutable (Join-Path $buyer 'heat3_povorotnik.exe') `
        -BuyerIntegrity (Join-Path $buyer 'heat3_povorotnik.exe.integrity') `
        -BuyerUpdateHelper (Join-Path $buyer 'heat-update-helper.exe') `
        -SellerExecutable (Join-Path $seller 'heat-license-manager.exe') `
        -SellerIntegrity (Join-Path $seller 'heat-license-manager.exe.integrity') `
        -BuyerOutputDirectory $buyerOutput -SellerOutputDirectory $sellerOutput `
        -BuyerVersion '2.0.0' -SellerVersion '0.1.0' -ArchiveDate '20261209' -WixRoot $WixRoot | Out-Null

    $buyerFiles = @(Get-ChildItem -LiteralPath $buyerOutput -File | ForEach-Object Name | Sort-Object)
    $sellerFiles = @(Get-ChildItem -LiteralPath $sellerOutput -File | ForEach-Object Name | Sort-Object)
    $expectedBuyer = @('heat3_povorotnik-2.0.0-20261209.zip', 'heat3_povorotnik-2.0.0.msi') | Sort-Object
    $expectedSeller = @('heat-license-manager-0.1.0-20261209.zip', 'heat-license-manager-0.1.0.msi') | Sort-Object
    if ($buyerFiles.Count -ne $expectedBuyer.Count -or
        @(Compare-Object -ReferenceObject $expectedBuyer -DifferenceObject $buyerFiles).Count -gt 0 -or
        $sellerFiles.Count -ne $expectedSeller.Count -or
        @(Compare-Object -ReferenceObject $expectedSeller -DifferenceObject $sellerFiles).Count -gt 0) {
        throw 'Package-layout fixture outputs do not match exact profile allowlists.'
    }
    if (@(Get-ChildItem -LiteralPath $buyerOutput -Recurse -File | Where-Object Name -Match 'license.manager|seller').Count -gt 0 -or
        @(Get-ChildItem -LiteralPath $sellerOutput -Recurse -File | Where-Object Name -Match 'povorotnik|update.helper').Count -gt 0) {
        throw 'Buyer and seller package outputs crossed profile boundaries.'
    }
    Write-Output 'PASS: coordinator-owned WiX package layout produced and inspected 2 MSI files and 2 profile-isolated ZIP files.'
} finally {
    if (Test-Path -LiteralPath $root) {
        $resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $root).Path)
        $expectedPrefix = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') +
            [IO.Path]::DirectorySeparatorChar + $prefix
        if (-not $resolved.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a fixture outside the package-layout test prefix.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    }
}
