# Public projection writer — fixture-only, no real release capability.
# A future separately controlled production process must implement the
# approved immutable handoff and receive only a scoped publication capability.
param([Parameter(Mandatory = $true)][object]$Projection)
$ErrorActionPreference = 'Stop'
$script:PublicRepository = 'Snidget-lab/releases'

function Invoke-GitHubJson([string]$Method, [string]$Path, [object]$Body, [string]$Token,
    [int[]]$ExpectedStatus = @(200)) {
    $api = 'https://api.github.test'
    if ($Token -cne 'fixture-write-token' -or
        $Path -cnotmatch '^repos/Snidget-lab/releases(?:$|/)' -or
        $Path -match '\.\.|\\|#|%2[fF]|%5[cC]' -or
        $Method -cnotin @('GET','POST','PATCH')) {
        throw 'Public fixture writer rejected a nonpublic path, method or capability.'
    }
    $headers = @{
        Accept = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = '2022-11-28'
        Authorization = "Bearer $Token"
    }
    $request = @{
        Method = $Method
        Uri = "$api/$Path"
        Headers = $headers
        TimeoutSec = 60
        MaximumRedirection = 0
        SkipHttpErrorCheck = $true
    }
    if ($null -ne $Body) {
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = $Body | ConvertTo-Json -Depth 12 -Compress
    }
    try { $response = Invoke-WebRequest @request }
    catch { throw 'GitHub API transport failed; response details were withheld.' }
    $status = [int]$response.StatusCode
    if ($status -notin $ExpectedStatus) { throw "GitHub API request failed with HTTP $status; response details were withheld." }
    $data = $null
    if (-not [string]::IsNullOrWhiteSpace([string]$response.Content)) {
        # Preserve the root JSON shape, including zero/one-element arrays.
        try { $data = ConvertFrom-Json -InputObject ([string]$response.Content) -NoEnumerate -ErrorAction Stop }
        catch { throw 'GitHub API returned invalid JSON; response details were withheld.' }
    }
    return [pscustomobject]@{ Status = $status; Data = $data }
}

function Compare-Version([string]$Left, [string]$Right) {
    $leftParts = $Left.Split('.')
    $rightParts = $Right.Split('.')
    for ($i = 0; $i -lt 3; $i++) {
        $a = [System.Numerics.BigInteger]::Parse($leftParts[$i])
        $b = [System.Numerics.BigInteger]::Parse($rightParts[$i])
        if ($a -gt $b) { return 1 }
        if ($a -lt $b) { return -1 }
    }
    return 0
}

function Open-PinnedBuyerFile([string]$Path, [object]$Record) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Buyer projection input must be a regular file.'
    }
    # Windows file sharing denies concurrent writes and deletion while the
    # read handle is retained. The trusted worker must also isolate the
    # enclosing directory and OS identity from untrusted writers.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
        if ($stream.Length -ne [long]$Record.size_bytes -or $hash -cne $Record.sha256) {
            throw 'Buyer file differs from its fixed signed or projected inventory.'
        }
        $stream.Position = 0
        return $stream
    } catch { $stream.Dispose(); throw }
}

function Get-ProjectedRecord([object]$Validated, [string]$Name) {
    $record = @($Validated.Records | Where-Object { $_.name -ceq $Name })
    if ($record.Count -ne 1) { throw 'Public projection record missing or ambiguous.' }
    return $record[0]
}

function Assert-PublicTagTarget([string]$Tag, [string]$Sha, [string]$Token, [switch]$AllowAbsent) {
    $path = [uri]::EscapeDataString($Tag)
    $ref = Invoke-GitHubJson GET "repos/$($script:PublicRepository)/git/ref/tags/$path" $null $Token @(200,404)
    if ($ref.Status -eq 404 -and $AllowAbsent) { return }
    if ($ref.Status -ne 200 -or $ref.Data.ref -cne "refs/tags/$Tag" -or
        $ref.Data.object.type -cne 'commit' -or $ref.Data.object.sha -cne $Sha) {
        throw 'Public product tag does not resolve to the exact approved coordinator commit.'
    }
}

function Get-MaxPublishedVersion([string]$ProductId, [string]$Token) {
    $maxVersion = $null
    for ($page = 1; $page -le 10; $page++) {
        $list = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases?per_page=100&page=$page" $null $Token @(200)).Data
        if ($list -isnot [array] -or $list.Count -gt 100) { throw 'Public release inventory is invalid.' }
        foreach ($item in $list) {
            if ($item.draft -eq $false -and $item.prerelease -eq $false -and
                $item.tag_name -cmatch ('^' + [regex]::Escape($ProductId) + '-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')) {
                $version = $Matches[1] + '.' + $Matches[2] + '.' + $Matches[3]
                if ($null -eq $maxVersion -or (Compare-Version $version $maxVersion) -gt 0) { $maxVersion = $version }
            }
        }
        if ($list.Count -lt 100) { break }
        if ($page -eq 10) { throw 'Product release history exceeds the bounded monotonicity scan.' }
    }
    return $maxVersion
}

function Invoke-Publication([object]$Validated) {
    if ($env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN -cne 'fixture-write-token') {
        throw 'Public fixture writer requires the explicit synthetic write capability.'
    }
    $token = $env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN
    $repo = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)" $null $token @(200)).Data
    if ($repo.full_name -cne $script:PublicRepository -or $repo.private -ne $false -or
        $repo.archived -eq $true -or $repo.default_branch -cne 'main') {
        throw 'Buyer publication destination is not the approved shared public release repository on main.'
    }
    $mainBranch = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/branches/main" $null $token @(200)).Data
    if ($mainBranch.name -cne 'main' -or
        [string]$mainBranch.commit.sha -cne [string]$Validated.CoordinatorSha) {
        throw 'Shared coordinator main or executing commit does not match the signed archive coordinator identity.'
    }
    $version = [string]$Validated.Version
    $productId = [string]$Validated.ProductId
    $tag = "$productId-v$version"
    $expectedFiles = @($Validated.Names)
    $expectedPath = [uri]::EscapeDataString($tag)
    $existingResponse = Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases/tags/$expectedPath" $null $token @(200, 404)
    $release = if ($existingResponse.Status -eq 200) { $existingResponse.Data } else { $null }

    $approvedSha = [string]$Validated.CoordinatorSha
    $maxVersion = Get-MaxPublishedVersion $productId $token
    if ($null -ne $release -and $release.draft -eq $false -and $release.prerelease -eq $false) {
        if ($release.tag_name -cne $tag -or $release.target_commitish -cne $approvedSha) { throw 'Existing public release identity conflicts with the buyer candidate.' }
        Assert-PublicTagTarget $tag $approvedSha $token
        Assert-PublicAssetsExact $release $expectedFiles $Validated
        Write-Output "Buyer release already exists with exact verified assets: $tag. No mutation performed."
        return
    }
    if ($null -ne $release) {
        if ($release.tag_name -cne $tag -or $release.draft -ne $true -or $release.prerelease -ne $false -or
            $release.target_commitish -cne $approvedSha -or $release.name -cne "HEAT3 $version" -or
            $release.body -cne "Stable buyer release for Product ID $productId.") {
            throw 'Existing product-tag draft conflicts with the validated buyer candidate.'
        }
        Assert-PublicTagTarget $tag $approvedSha $token -AllowAbsent
        if ($null -ne $maxVersion -and (Compare-Version $version $maxVersion) -le 0) {
            throw 'A draft retry is not monotonic relative to already published product versions.'
        }
    } else {
        if ($null -ne $maxVersion -and (Compare-Version $version $maxVersion) -le 0) {
            throw 'Buyer release version must be newer than the latest published version for this product.'
        }
        $ref = Invoke-GitHubJson GET "repos/$($script:PublicRepository)/git/ref/tags/$expectedPath" $null $token @(200, 404)
        if ($ref.Status -eq 200) { throw 'Product version tag already exists without a resumable release.' }
        $create = [ordered]@{
            tag_name = $tag
            target_commitish = $approvedSha
            name = "HEAT3 $version"
            body = "Stable buyer release for Product ID $productId."
            draft = $true
            prerelease = $false
            make_latest = 'false'
        }
        $release = (Invoke-GitHubJson POST "repos/$($script:PublicRepository)/releases" $create $token @(201)).Data
        if ($release.tag_name -cne $tag -or $release.draft -ne $true -or
            $release.target_commitish -cne $approvedSha) {
            throw 'New public buyer draft release does not match the requested product identity.'
        }
    }

    $assetState = @($release.assets)
    if (@($assetState | Where-Object { $_.name -cnotin $expectedFiles }).Count -gt 0) {
        throw 'Existing public buyer draft contains an asset outside the exact publication allowlist.'
    }
    foreach ($remote in $assetState) {
        $expected = Get-ProjectedRecord $Validated $remote.name
        if ($remote.digest -cne "sha256:$($expected.sha256)" -or
            [long]$remote.size -ne [long]$expected.size_bytes) {
            throw "Existing public draft asset '$($remote.name)' differs from the buyer candidate; it will not be overwritten."
        }
    }
    foreach ($name in $expectedFiles) {
        if (@($assetState | Where-Object name -CEQ $name).Count -eq 1) { continue }
        $local = Join-Path $Validated.PublicDirectory $name
        $uploadHost = 'uploads.github.test'
        $uploadUri = "https://$uploadHost/repos/$($script:PublicRepository)/releases/$($release.id)/assets?name=$([uri]::EscapeDataString($name))"
        $contentType = if ($name.EndsWith('.msi')) { 'application/octet-stream' }
            elseif ($name.EndsWith('.zip')) { 'application/zip' }
            elseif ($name.EndsWith('.json')) { 'application/json' }
            else { 'text/plain; charset=utf-8' }
        $headers = @{ Authorization = "Bearer $token"; Accept = 'application/vnd.github+json' }
        try {
            $uploaded = Invoke-WebRequest -Method POST -Uri $uploadUri -Headers $headers -InFile $local `
                -ContentType $contentType -TimeoutSec 180 -MaximumRedirection 0 -SkipHttpErrorCheck
        } catch { throw "Buyer asset upload failed for '$name'; response details were withheld." }
        if ([int]$uploaded.StatusCode -ne 201) { throw "Buyer asset upload failed for '$name' with HTTP $([int]$uploaded.StatusCode)." }
    }

    $draft = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases/$($release.id)" $null $token @(200)).Data
    Assert-PublicAssetsExact $draft $expectedFiles $Validated -AllowDraft
    if ($draft.id -ne $release.id -or $draft.target_commitish -cne $approvedSha) {
        throw 'Public draft identity changed before promotion.'
    }
    Assert-PublicTagTarget $tag $approvedSha $token -AllowAbsent
    $latest = Get-MaxPublishedVersion $productId $token
    if ($null -ne $latest -and (Compare-Version $version $latest) -le 0) {
        throw 'A newer or equal product version appeared before promotion.'
    }
    $patch = [ordered]@{ draft = $false; prerelease = $false; make_latest = 'false' }
    [void](Invoke-GitHubJson PATCH "repos/$($script:PublicRepository)/releases/$($release.id)" $patch $token @(200))
    $published = (Invoke-GitHubJson GET "repos/$($script:PublicRepository)/releases/tags/$expectedPath" $null $token @(200)).Data
    if ($published.id -ne $release.id -or $published.tag_name -cne $tag -or
        $published.draft -ne $false -or $published.prerelease -ne $false -or $published.target_commitish -cne $approvedSha) {
        throw 'Public buyer release read-back did not confirm the exact published product tag.'
    }
    Assert-PublicTagTarget $tag $approvedSha $token
    Assert-PublicAssetsExact $published $expectedFiles $Validated
    Write-Output "Buyer release published and read back with only the exact allowlist: $tag."
}

function Assert-PublicAssetsExact([object]$Release, [string[]]$ExpectedNames, [object]$Validated,
    [switch]$AllowDraft) {
    if ($Release.tag_name -cne "$($Validated.ProductId)-v$($Validated.Version)" -or
        $Release.prerelease -ne $false -or ($AllowDraft -and $Release.draft -ne $true)) {
        throw 'Public release read-back identity or draft state is invalid.'
    }
    $assets = @($Release.assets)
    if ($assets.Count -ne $ExpectedNames.Count -or
        @($assets | Where-Object { $_.name -cnotin $ExpectedNames }).Count -gt 0) {
        throw 'Public release read-back contains missing or unexpected assets.'
    }
    foreach ($name in $ExpectedNames) {
        $expected = Get-ProjectedRecord $Validated $name
        $remote = @($assets | Where-Object name -CEQ $name)
        if ($remote.Count -ne 1 -or $remote[0].state -cne 'uploaded' -or
            $remote[0].digest -cne "sha256:$($expected.sha256)" -or
            [long]$remote[0].size -ne [long]$expected.size_bytes) {
            throw "Public release asset '$name' failed digest/size read-back."
        }
    }
}

# Reject extra fields, including any private source or archive identity.
$properties = @($Projection.PSObject.Properties.Name | Sort-Object)
if (($properties -join ',') -cne 'CoordinatorSha,Names,ProductId,PublicDirectory,Records,Version' -or
    $Projection.ProductId -cne '00000000000000000000000000000001' -or
    $Projection.Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' -or
    $Projection.CoordinatorSha -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Public projection descriptor contains unsupported identity or fields.'
}
$httpCommand = Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue
if ($null -eq $httpCommand -or $httpCommand.CommandType -ne 'Function' -or
    $env:HEAT3_PUBLIC_RELEASE_WRITE_TOKEN -cne 'fixture-write-token') {
    throw 'Public writer is restricted to explicit mocked transport and synthetic write capability.'
}
# This is a fixture scope check, not OS-level isolation. Real writer must
# run separately under an identity unable to read private inputs or tokens.
foreach ($name in @('HEAT3_PRIVATE_ARCHIVE_READ_TOKEN','HEAT3_PRIVATE_ARCHIVE_TOKEN',
    'HEAT3_RELEASE_PUBLISH_TOKEN','HEAT3_ARTIFACT_SIGNING_SEED','HEAT_LICENSE_MANAGER_ARTIFACT_SIGNING_SEED',
    'HEAT3_UPDATE_SIGNING_SEED','HEAT3_FIXTURE_UPDATE_SEED','HEAT3_CODESIGN_CERT_BASE64',
    'HEAT3_CODESIGN_CERT_PASSWORD','HEAT_LICENSE_MANAGER_CODESIGN_CERT_BASE64','HEAT_LICENSE_MANAGER_CODESIGN_CERT_PASSWORD')) {
    if ([Environment]::GetEnvironmentVariable($name, 'Process')) {
        throw 'Public fixture writer must not receive private or signing capability.'
    }
}
$root = Get-Item -LiteralPath $Projection.PublicDirectory -Force
if (-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Public projection directory must be regular.'
}
$entries = @(Get-ChildItem -LiteralPath $root.FullName -Force)
$version = [regex]::Escape($Projection.Version)
$zip = @($entries | Where-Object Name -CMATCH "^heat3_povorotnik-$version-[0-9]{8}\.zip$")
$names = @("heat3_povorotnik-$($Projection.Version).msi", 'update-manifest-v1.json',
    'release-provenance.json', 'SHA256SUMS')
if ($zip.Count -ne 1) { throw 'Public projection ZIP identity is ambiguous.' }
$names += $zip[0].Name
if ($entries.Count -ne 5 -or $Projection.Records.Count -ne 5 -or $Projection.Names.Count -ne 5 -or
    (@($Projection.Names | Sort-Object) -join ',') -cne (@($names | Sort-Object) -join ',') -or
    @($entries | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin $names }).Count -ne 0) {
    throw 'Public projection inventory is not the exact five-file allowlist.'
}
$locks = [Collections.Generic.List[IO.FileStream]]::new()
try {
    foreach ($name in $names) {
        $record = Get-ProjectedRecord $Projection $name
        if ((@($record.Keys | Sort-Object) -join ',') -cne 'name,sha256,size_bytes' -or
            $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [long]$record.size_bytes -le 0) {
            throw 'Public projection digest record is malformed.'
        }
        $locks.Add((Open-PinnedBuyerFile (Join-Path $root.FullName $name) $record))
    }
    Invoke-Publication $Projection
} finally {
    foreach ($handle in $locks) { $handle.Dispose() }
}
