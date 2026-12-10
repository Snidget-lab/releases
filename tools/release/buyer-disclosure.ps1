# Shared read-only buyer payload disclosure checks. Dot-source from trusted tooling.
# This is a supplementary screen, not proof of absence of arbitrary secrets.
function Assert-NoKnownPrivateBytes([string]$Path, [string[]]$Values) {
    # Conservative supplementary screen, not proof of absence of secrets.
    # Scan raw bytes in bounded chunks (including a boundary overlap) for
    # ASCII/UTF-8 and UTF-16LE/BE representations. Never echo matched values.
    $encoding = [Text.Encoding]::Latin1
    $patterns = @(
        foreach ($value in @($Values | Sort-Object -Unique)) {
            if ([string]::IsNullOrWhiteSpace($value)) { throw 'Private disclosure screen has an empty policy value.' }
            foreach ($codec in @([Text.Encoding]::UTF8, [Text.Encoding]::Unicode, [Text.Encoding]::BigEndianUnicode)) {
                $category = if ($value -cmatch '^[0-9]{9,}$') { 'numeric-identifier' }
                    elseif ($value.StartsWith('-----BEGIN ', [StringComparison]::Ordinal)) { 'key-header' }
                    elseif ($value -match '^Snidget-lab[/\\]') { 'repository-marker' }
                    elseif ($value -ceq 'heat-license-manager.exe') { 'seller-marker' }
                    else { 'lineage-marker' }
                [pscustomobject]@{ Bytes = $encoding.GetString($codec.GetBytes($value)); Category = $category }
            }
        }
    )
    $overlap = [int](($patterns | ForEach-Object { $_.Bytes.Length } | Measure-Object -Maximum).Maximum) - 1
    $stream = [IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 1073741824) {
            throw 'Buyer disclosure screen cannot inspect this file size.'
        }
        $buffer = [byte[]]::new(1048576)
        $tail = ''
        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $chunk = $tail + $encoding.GetString($buffer, 0, $read)
            foreach ($pattern in $patterns) {
                if ($chunk.IndexOf($pattern.Bytes, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $errorRecord = [InvalidOperationException]::new('Buyer disclosure screen detected a prohibited private marker.')
                    $errorRecord.Data['DisclosureCategory'] = $pattern.Category
                    throw $errorRecord
                }
            }
            $tail = $chunk.Substring([Math]::Max(0, $chunk.Length - $overlap))
        }
    } finally { $stream.Dispose() }
}

function Assert-BuyerDisclosureScreen([object]$Index, [string[]]$Paths) {
    $values = @(
        [string]$Index.source_commit,
        [string]$Index.source_artifact_digest,
        [string]$Index.candidate_index_sha256,
        [string]$Index.archive_release_tag,
        'Snidget-lab/heat-toolkit',
        'Snidget-lab\heat-toolkit',
        'Snidget-lab/private-releases',
        'Snidget-lab\private-releases',
        '-----BEGIN PRIVATE KEY-----',
        '-----BEGIN RSA PRIVATE KEY-----',
        '-----BEGIN EC PRIVATE KEY-----',
        '-----BEGIN OPENSSH PRIVATE KEY-----',
        'heat-license-manager.exe'
    )
    # Short numeric identifiers could occur innocently in a binary. Match
    # their exact decimal bytes only for long IDs; all other lineage is
    # excluded by the structured public provenance allowlist.
    foreach ($id in @([string]$Index.source_run_id, [string]$Index.source_artifact_id)) {
        if ($id -cmatch '^[0-9]{9,}$') { $values += $id }
    }
    foreach ($path in $Paths) { Assert-NoKnownPrivateBytes $path $values }
}

function Assert-BuyerMsiDisclosure([object]$Index, [string]$MsiPath,
    [string]$ZipExecutable, [string]$ZipIntegrity, [string]$WixRoot = $env:WIX) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Buyer MSI inspection requires Windows.'
    }
    $dark = $null
    $candidates = @(
        $WixRoot,
        (Join-Path $env:LOCALAPPDATA 'Programs\WiX Toolset v3.14.1'),
        'C:\Program Files (x86)\WiX Toolset v3.14',
        'C:\Program Files\WiX Toolset v3.14'
    ) | Where-Object { $_ }
    foreach ($candidate in $candidates) {
        foreach ($directory in @($candidate, (Join-Path $candidate 'bin'))) {
            $tool = Join-Path $directory 'dark.exe'
            if ((Test-Path -LiteralPath $tool -PathType Leaf) -and
                [Diagnostics.FileVersionInfo]::GetVersionInfo($tool).ProductVersion -match '^3\.14\.1(?:\.|$)') {
                $dark = $tool
                break
            }
        }
        if ($dark) { break }
    }
    if (-not $dark) { throw 'Pinned WiX 3.14.1 decompiler is required for buyer MSI inspection.' }

    $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $root = Join-Path $temp ('heat3-msi-disclosure-' + [guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $root) { throw 'MSI inspection directory already exists.' }
    New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
    try {
        $export = Join-Path $root 'extract'
        $wxs = Join-Path $root 'decompiled.wxs'
        New-Item -ItemType Directory -Path $export -ErrorAction Stop | Out-Null
        $before = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
        # Decompile and extract embedded CAB without installing or executing
        # any package payload. Suppress untrusted decompiler diagnostic text.
        & $dark -nologo -x $export -out $wxs $MsiPath 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wxs -PathType Leaf)) {
            throw 'WiX could not completely inspect the buyer MSI.'
        }
        $items = @(Get-ChildItem -LiteralPath $root -Force -Recurse)
        if (@($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
            throw 'MSI inspection produced a link or reparse point.'
        }
        $fileRoot = Join-Path $export 'File'
        $payload = @(Get-ChildItem -LiteralPath $fileRoot -Force)
        $expected = @('product_exe', 'product_integrity', 'product_update_helper')
        if ($payload.Count -ne $expected.Count -or
            @($payload | Where-Object { $_.PSIsContainer -or $_.Name -cnotin $expected }).Count -gt 0) {
            throw 'Buyer MSI extracted payload differs from its exact allowlist.'
        }
        foreach ($name in $expected) {
            if (@($payload | Where-Object Name -CEQ $name).Count -ne 1) {
                throw 'Buyer MSI has a missing or ambiguous extracted file.'
            }
        }
        foreach ($pair in @(
            @{ Id = 'product_exe'; Path = $ZipExecutable },
            @{ Id = 'product_integrity'; Path = $ZipIntegrity }
        )) {
            $file = Join-Path $fileRoot $pair.Id
            if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne
                (Get-FileHash -LiteralPath $pair.Path -Algorithm SHA256).Hash) {
                throw 'Buyer MSI executable or integrity sidecar differs from the signed ZIP.'
            }
        }
        # Inspect the decompiled metadata and every extracted regular file,
        # including the helper and any exported WiX UI/Binary resources.
        $scan = @($items | Where-Object { -not $_.PSIsContainer } | ForEach-Object FullName)
        Assert-BuyerDisclosureScreen $Index $scan
        if ((Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash -cne $before) {
            throw 'Buyer MSI bytes changed during inspection.'
        }
    } finally {
        if (Test-Path -LiteralPath $root) {
            $item = Get-Item -LiteralPath $root -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Refusing cleanup of linked MSI inspection root.'
            }
            if (@(Get-ChildItem -LiteralPath $root -Recurse -Force | Where-Object {
                $_.Attributes -band [IO.FileAttributes]::ReparsePoint
            }).Count -gt 0) {
                throw 'Refusing recursive cleanup of linked MSI inspection contents.'
            }
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
        }
    }
}
