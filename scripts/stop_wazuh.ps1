[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SingleNodeDir = Join-Path $ProjectRoot "external\wazuh-docker\single-node"

if (-not (Test-Path $SingleNodeDir)) {
  Write-Host "No Wazuh single-node checkout found at $SingleNodeDir"
  exit 0
}

Push-Location $SingleNodeDir
try {
  docker compose down
} finally {
  Pop-Location
}

