param([Parameter(Mandatory = $true)][string]$RunnerTemp)

$ErrorActionPreference = 'Stop'

$rootItem = Get-Item -LiteralPath $RunnerTemp -Force -ErrorAction Stop
if (-not $rootItem.PSIsContainer -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Production signing cleanup requires a real runner temp directory.'
}
$root = [IO.Path]::GetFullPath($rootItem.FullName).TrimEnd('\', '/')
$volumeRoot = [IO.Path]::GetPathRoot($root).TrimEnd('\', '/')
if ($root.Equals($volumeRoot, [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($root) -cne '_temp') {
    throw 'Production signing cleanup only accepts the GitHub runner _temp directory.'
}

$ownedNames = @(
    'heat3-source-candidate',
    'heat3-release-staging',
    'heat3-private-archive',
    'heat3-buyer-publish',
    'heat3-coordinator-cargo-target'
)
function Assert-NoReparsePoints([string]$Directory) {
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($Directory)
    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        foreach ($child in Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop) {
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Refusing to remove a production signing directory containing links.'
            }
            if ($child.PSIsContainer) { $pending.Push($child.FullName) }
        }
    }
}
foreach ($name in $ownedNames) {
    $target = [IO.Path]::GetFullPath((Join-Path $root $name))
    if (-not [IO.Path]::GetDirectoryName($target).Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A production signing cleanup path escaped the runner temp directory.'
    }
    if (-not (Test-Path -LiteralPath $target)) { continue }
    $item = Get-Item -LiteralPath $target -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to remove a non-directory or linked production signing path: $name"
    }
    Assert-NoReparsePoints $target
    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $target) { throw "Production signing cleanup did not remove $name." }
}

$composerWork = @(Get-ChildItem -LiteralPath $root -Directory -Force -Filter 'heat3-private-composer-build-*')
foreach ($item in $composerWork) {
    if ($item.Name -cnotmatch '^heat3-private-composer-build-[0-9a-f]{32}$' -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($item.FullName)).Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to remove an unexpected coordinator composer temp path.'
    }
    Assert-NoReparsePoints $item.FullName
    Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $item.FullName) { throw 'Coordinator composer temporary cleanup did not complete.' }
}

Write-Output 'Coordinator production run-scoped temporary data cleanup: PASS.'
