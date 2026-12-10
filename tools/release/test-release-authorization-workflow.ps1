$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '../..'
$workflow = Get-Content -LiteralPath (Join-Path $root '.github/workflows/heat3-release-authorization.yml') -Raw
# Legacy private-input workflows are deliberately inert reference material.
foreach ($name in @('heat3-production-sign.yml','heat3-production-publish.yml','heat3-release-preflight.yml')) {
    if (Test-Path -LiteralPath (Join-Path $root ".github/workflows/$name")) {
        throw 'A retired private-input workflow is still publicly dispatchable.'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $root "tools/release/reference-workflows/$name") -PathType Leaf)) {
        throw 'A retired workflow reference is missing.'
    }
}
foreach ($active in @(Get-ChildItem -LiteralPath (Join-Path $root '.github/workflows') -File)) {
    $text = Get-Content -LiteralPath $active.FullName -Raw
    if ($text -match '(?m)^\s+(source_sha|private_archive_release_id):\s*$' -or
        $text -match '(?i)secrets\.HEAT3_.*(PRIVATE_KEY|SIGNING_SEED|CERTIFICATE|PASSWORD)' -or
        $text -match '(?i)uses:\s*\./tools/release/reference-workflows/') {
        throw 'An active public workflow declares a private input, privileged credential or retired reference.'
    }
}
# Approval is an opaque control-plane event, not authority to execute private operations.
if ([regex]::Matches($workflow, '(?m)^permissions: \{\}\s*$').Count -ne 1 -or
    [regex]::Matches($workflow, '(?m)^\s*permissions:').Count -ne 1 -or
    $workflow -match '(?im)^\s*uses:|\bsecrets\.|\bgithub\.token\b|\bGITHUB_TOKEN\b|\bworkflow_call:|\bworkflow_run:|\bpull_request:|\bpush:|\brepository_dispatch:|\bsource_sha:|\bprivate_archive_release_id:|\bInvoke-(RestMethod|WebRequest)\b') {
    throw 'Authorization must not use actions, tokens, private inputs, automatic triggers or network requests.'
}
$inputSection = [regex]::Match($workflow, '(?ms)^    inputs:\r?\n(?<body>.*?)(?=^permissions:)')
$inputNames = @([regex]::Matches($inputSection.Groups['body'].Value, '(?m)^      ([a-z_]+):\s*$') | ForEach-Object { $_.Groups[1].Value })
if (($inputNames -join ',') -cne 'request_id,operation') { throw 'Unexpected authorization inputs.' }
$jobs = @([regex]::Matches($workflow, '(?m)^  ([a-z-]+):\s*$') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -cne 'workflow_dispatch' })
if (($jobs -join ',') -cne 'validate-request,approve-sign,approve-publish') { throw 'Unexpected authorization job set.' }
foreach ($purpose in @('sign','publish')) {
    $job = [regex]::Match($workflow, "(?ms)^  approve-${purpose}:\r?\n(?<body>.*?)(?=^  [a-z-]+:\s*$|\z)").Groups['body'].Value
    if (-not $job.Contains('name: Authorize ' + $purpose + ' ${{ needs.validate-request.outputs.request_id }}') -or
        -not $job.Contains('needs: validate-request') -or
        -not $job.Contains("environment: production-$purpose") -or
        -not $job.Contains("needs.validate-request.result == 'success' && needs.validate-request.outputs.operation == '$purpose'") -or
        [regex]::Matches($job, '(?m)^      - name:').Count -ne 1 -or
        [regex]::Matches($job, '(?m)^        run: \|\s*$').Count -ne 1 -or
        $job -match '(?im)^\s*env:|\binputs\.|\bsecrets\.|\buses:') {
        throw "Unexpected protected authorization job contract for $purpose."
    }
    $body = [regex]::Match($job, '(?ms)^        run: \|\r?\n(?<body>.*)\z').Groups['body'].Value.Trim()
    $expected = if ($purpose -ceq 'sign') {
        "Write-Output 'Signing authorization job completed. No signing or private data processing occurred.'"
    } else {
        "Write-Output 'Publication authorization job completed. No publication or private data processing occurred.'"
    }
    if ($body -cne $expected) { throw 'Protected job must contain only the fixed receipt message.' }
}

# Execute the actual inline request guard with synthetic inputs; no dispatch or secrets.
$guardMatch = [regex]::Match($workflow, '(?ms)^        run: \|\r?\n(?<body>.*?)(?=^  approve-sign:)')
if (-not $guardMatch.Success) { throw 'Opaque request guard missing.' }
$guard = [scriptblock]::Create(($guardMatch.Groups['body'].Value -replace '(?m)^ {10}', ''))
$names = @('GITHUB_REPOSITORY','GITHUB_REF','GITHUB_EVENT_NAME','GITHUB_SHA','REQUEST_ID','OPERATION','GITHUB_OUTPUT')
$old = @{}
foreach ($name in $names) { $old[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('heat3-authorization-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $env:GITHUB_REPOSITORY = 'Snidget-lab/releases'
    $env:GITHUB_REF = 'refs/heads/main'
    $env:GITHUB_EVENT_NAME = 'workflow_dispatch'
    $env:GITHUB_SHA = 'a' * 40
    $env:REQUEST_ID = '1234567890abcdef1234567890abcdef'
    $env:OPERATION = 'sign'
    $env:GITHUB_OUTPUT = Join-Path $temp 'output.txt'
    foreach ($purpose in @('sign','publish')) {
        $env:OPERATION = $purpose
        [IO.File]::WriteAllText($env:GITHUB_OUTPUT, '')
        & $guard
        $lines = @(Get-Content -LiteralPath $env:GITHUB_OUTPUT)
        if (($lines -join ',') -cne "request_id=$env:REQUEST_ID,operation=$purpose") {
            throw 'Guard emitted unexpected public output.'
        }
    }
    $cases = @(
        @{ Name='empty ID'; Variable='REQUEST_ID'; Value='' },
        @{ Name='zero ID'; Variable='REQUEST_ID'; Value=('0' * 32) },
        @{ Name='private SHA shape'; Variable='REQUEST_ID'; Value=('a' * 40) },
        @{ Name='numeric archive ID'; Variable='REQUEST_ID'; Value='987654321' },
        @{ Name='uppercase'; Variable='REQUEST_ID'; Value=('A' * 32) },
        @{ Name='newline'; Variable='REQUEST_ID'; Value=("1234567890abcdef1234567890abcdef" + [char]10 + 'operation=sign') },
        @{ Name='wrong purpose'; Variable='OPERATION'; Value='release' },
        @{ Name='wrong repo'; Variable='GITHUB_REPOSITORY'; Value='Snidget-lab/heat-toolkit' },
        @{ Name='wrong branch'; Variable='GITHUB_REF'; Value='refs/heads/feature' },
        @{ Name='wrong event'; Variable='GITHUB_EVENT_NAME'; Value='push' },
        @{ Name='invalid public SHA'; Variable='GITHUB_SHA'; Value='main' }
    )
    foreach ($case in $cases) {
        $before = [Environment]::GetEnvironmentVariable($case.Variable, 'Process')
        [IO.File]::WriteAllText($env:GITHUB_OUTPUT, '')
        [Environment]::SetEnvironmentVariable($case.Variable, $case.Value, 'Process')
        $rejected = $false
        try { & $guard } catch { $rejected = $true }
        finally { [Environment]::SetEnvironmentVariable($case.Variable, $before, 'Process') }
        if (-not $rejected -or (Get-Item -LiteralPath $env:GITHUB_OUTPUT).Length -ne 0) {
            throw "Opaque authorization guard accepted or emitted output for $($case.Name)."
        }
    }
    Write-Output 'Opaque authorization fixture tests: PASS (2 accepted purposes, 11 rejected requests; no network or private execution).'
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $old[$name], 'Process') }
    Remove-Item -LiteralPath $temp -Recurse -Force
}
