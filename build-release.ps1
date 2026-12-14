param([switch]$Offline)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    $options = @('build', '--release', '--locked', '--bin', 'paths_parser_rs', '--message-format=json-render-diagnostics')
    if ($Offline) { $options += '--offline' }
    $binary = $null
    & cargo @options | ForEach-Object {
        $event = $_ | ConvertFrom-Json
        if ($event.reason -eq 'compiler-artifact' -and $event.target.name -eq 'paths_parser_rs' -and $event.executable) {
            $binary = $event.executable
        }
    }
    if ($LASTEXITCODE -ne 0 -or !$binary) { throw 'Release build failed.' }

    $destination = Join-Path $PSScriptRoot 'FileInspection.exe'
    try {
        [System.IO.File]::Copy($binary, $destination, $true)
    } catch [System.IO.IOException], [System.UnauthorizedAccessException] {
        if (!(Test-Path -LiteralPath $destination -PathType Leaf)) { throw }
        $destination = Join-Path $PSScriptRoot ('FileInspection-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.exe')
        [System.IO.File]::Copy($binary, $destination, $false)
    }
    if ((Get-FileHash -LiteralPath $binary).Hash -ne (Get-FileHash -LiteralPath $destination).Hash) {
        throw 'Release copy failed verification.'
    }
    Write-Output $destination
} finally {
    Pop-Location
}
