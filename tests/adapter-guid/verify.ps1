$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..\..'
$source = @(
    Get-Content -Raw (Join-Path $root 'Backend\OriginalConfiguration.cs')
    Get-Content -Raw (Join-Path $root 'Backend\IpConfiguration.cs')
)
$pattern = 'Get-NetAdapter\s+-IncludeHidden\s*\|\s*Where-Object\s*\{(?<filter>[^{}]+)\}'
$filters = @($source | ForEach-Object { [regex]::Matches($_, $pattern) } | ForEach-Object { $_ })
if ($filters.Count -ne 4) { throw 'Expected four production adapter filters.' }
$target = [Guid]'137d3e02-bd99-4aa6-b106-f458a6459881'
$items = @(
    [pscustomobject]@{ InterfaceGuid = $null; PnPDeviceID = 'unrelated' }
    [pscustomobject]@{ InterfaceGuid = ''; PnPDeviceID = 'unrelated' }
    [pscustomobject]@{ InterfaceGuid = 'invalid-guid'; PnPDeviceID = 'unrelated' }
    [pscustomobject]@{ InterfaceGuid = '037d3e02-bd99-4aa6-b106-f458a6459881'; PnPDeviceID = 'unrelated' }
    [pscustomobject]@{ InterfaceGuid = '{137D3E02-BD99-4AA6-B106-F458A6459881}'; PnPDeviceID = 'test-device' }
)
foreach ($filter in $filters) {
    $predicate = [scriptblock]::Create($filter.Groups['filter'].Value)
    $matches = @($items | Where-Object $predicate)
    if ($matches.Count -ne 1 -or $matches[0].PnPDeviceID -ne 'test-device') { throw 'GUID filter failed.' }
    $duplicates = @(@($items) + @($items[-1]) | Where-Object $predicate)
    if ($duplicates.Count -ne 2) { throw 'Duplicate GUID was not preserved for uniqueness check.' }
    $missing = @($items[0..3] | Where-Object $predicate)
    if ($missing.Count -ne 0) { throw 'Missing target unexpectedly matched.' }
}
$ipSource = $source[1]
$guards = @([regex]::Matches($ipSource, '(?m)^\s*if \(\$a\.Count -ne 1 -or [^\r\n]+\{ throw ''adapter (?:identity unavailable|changed)'' \}'))
if ($guards.Count -ne 2) { throw 'Expected the two production mutation identity guards.' }
$pnp = 'test-device'
$d = [pscustomobject]@{ Pnp = $pnp; Index = 42 }
$good = [pscustomobject]@{ PnPDeviceID = $pnp; HardwareInterface = $true; Status = 'Disabled'; ifIndex = 42 }
foreach ($guard in $guards) {
    $check = [scriptblock]::Create($guard.Value)
    $a = @($good)
    & $check
    foreach ($bad in @(
        @(),
        @($good, $good),
        @([pscustomobject]@{ PnPDeviceID = 'other'; HardwareInterface = $true; Status = 'Disabled'; ifIndex = 42 }),
        @([pscustomobject]@{ PnPDeviceID = $pnp; HardwareInterface = $false; Status = 'Disabled'; ifIndex = 42 })
    )) {
        $a = @($bad)
        $rejected = $false
        try { & $check } catch { $rejected = $true }
        if (-not $rejected) { throw 'Identity guard accepted an invalid target.' }
    }
}
Write-Output 'PASS: production GUID filters and identity guards; synthetic data only.'
