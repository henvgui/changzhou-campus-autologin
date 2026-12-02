$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $taskRoot
try {
    $taskPython = Join-Path $taskRoot '.venv/Scripts/python.exe'
    & $taskPython -m pyflakes src tests scripts
    if ($LASTEXITCODE -ne 0) { throw 'Lint failed.' }
    & $taskPython -m pytest
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    & $taskPython -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed.' }
} finally {
    Pop-Location
}
