[CmdletBinding()]
param(
  [string]$WazuhVersion = "v4.14.5",
  [switch]$KeepLogs,
  [switch]$SkipTraffic
)

$ErrorActionPreference = "Stop"

$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ExternalDir = Join-Path $ProjectRoot "external"
$WazuhRoot = Join-Path $ExternalDir "wazuh-docker"
$SingleNodeDir = Join-Path $WazuhRoot "single-node"
$GeneratedDir = Join-Path $ProjectRoot "wazuh\generated"
$GeneratedManagerConf = Join-Path $GeneratedDir "wazuh_manager.conf"

function Convert-ToComposePath {
  param([string]$Path)
  return ((Resolve-Path $Path).Path -replace "\\", "/")
}

Write-Host "Project root: $ProjectRoot"
New-Item -ItemType Directory -Force $ExternalDir, $GeneratedDir, (Join-Path $ProjectRoot "logs"), (Join-Path $ProjectRoot "logs\app"), (Join-Path $ProjectRoot "logs\nginx") | Out-Null

if (-not (Test-Path (Join-Path $WazuhRoot ".git"))) {
  Write-Host "Cloning Wazuh Docker $WazuhVersion..."
  git clone --depth 1 --branch $WazuhVersion https://github.com/wazuh/wazuh-docker.git $WazuhRoot
} else {
  Write-Host "Using existing Wazuh checkout at $WazuhRoot"
}

if (-not (Test-Path $SingleNodeDir)) {
  throw "Wazuh single-node directory was not found at $SingleNodeDir"
}

if (-not $KeepLogs) {
  Write-Host "Resetting demo runtime logs..."
  Push-Location $ProjectRoot
  try {
    docker compose down | Out-Null
  } finally {
    Pop-Location
  }
  [System.IO.File]::WriteAllText((Join-Path $ProjectRoot "logs\app\security.log"), "")
  [System.IO.File]::WriteAllText((Join-Path $ProjectRoot "logs\nginx\access.log"), "")
  [System.IO.File]::WriteAllText((Join-Path $ProjectRoot "logs\nginx\error.log"), "")
}

Write-Host "Starting SIEM demo app stack..."
Push-Location $ProjectRoot
try {
  docker compose up --build -d --force-recreate
  if ($LASTEXITCODE -ne 0) {
    throw "Demo app Docker Compose startup failed."
  }
} finally {
  Pop-Location
}

Write-Host "Waiting for demo app health endpoint..."
$AppReady = $false
for ($Attempt = 1; $Attempt -le 30; $Attempt++) {
  try {
    $Health = Invoke-RestMethod -Uri "http://127.0.0.1:8080/health" -TimeoutSec 2
    if ($Health.status -eq "ok") {
      $AppReady = $true
      break
    }
  } catch {
    Start-Sleep -Seconds 2
  }
}

if (-not $AppReady) {
  throw "Demo app did not become healthy at http://127.0.0.1:8080/health."
}

$SourceManagerConf = Join-Path $SingleNodeDir "config\wazuh_cluster\wazuh_manager.conf"
$SourceContent = Get-Content -LiteralPath $SourceManagerConf -Raw
$DemoLocalfileBlock = @"

<!-- SIEM demo log collection -->
<ossec_config>
  <localfile>
    <location>/demo-logs/app/security.log</location>
    <log_format>json</log_format>
  </localfile>

  <localfile>
    <location>/demo-logs/nginx/access.log</location>
    <log_format>json</log_format>
  </localfile>
</ossec_config>
"@

Set-Content -LiteralPath $GeneratedManagerConf -Value ($SourceContent.TrimEnd() + $DemoLocalfileBlock + [Environment]::NewLine) -Encoding utf8

$LogsPath = Convert-ToComposePath (Join-Path $ProjectRoot "logs")
$RulesPath = Convert-ToComposePath (Join-Path $ProjectRoot "wazuh\local_rules.xml")
$ManagerConfPath = Convert-ToComposePath $GeneratedManagerConf
$OverridePath = Join-Path $SingleNodeDir "docker-compose.override.yml"

$OverrideContent = @"
services:
  wazuh.manager:
    volumes:
      - "${LogsPath}:/demo-logs:ro"
      - "${RulesPath}:/var/ossec/etc/rules/local_rules.xml:ro"
      - "${ManagerConfPath}:/wazuh-config-mount/etc/ossec.conf:ro"
"@

Set-Content -LiteralPath $OverridePath -Value $OverrideContent -Encoding utf8
Write-Host "Wrote Wazuh Compose override: $OverridePath"

Push-Location $SingleNodeDir
try {
  $RootCa = Join-Path $SingleNodeDir "config\wazuh_indexer_ssl_certs\root-ca.pem"
  if (-not (Test-Path $RootCa)) {
    Write-Host "Generating Wazuh self-signed certificates..."
    docker compose -f generate-indexer-certs.yml run --rm generator
    if ($LASTEXITCODE -ne 0) {
      throw "Wazuh certificate generation failed."
    }
  } else {
    Write-Host "Wazuh certificates already exist."
  }

  Write-Host "Starting Wazuh single-node stack..."
  docker compose up -d --force-recreate
  if ($LASTEXITCODE -ne 0) {
    throw "Wazuh Docker Compose startup failed."
  }
} finally {
  Pop-Location
}

if (-not $SkipTraffic) {
  Write-Host "Waiting for Wazuh analysis and log collection services..."
  $Ready = $false
  for ($Attempt = 1; $Attempt -le 60; $Attempt++) {
    $StatusText = docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control status 2>&1 | Out-String
    if ($StatusText -match "wazuh-analysisd is running" -and $StatusText -match "wazuh-logcollector is running") {
      $Ready = $true
      break
    }
    Start-Sleep -Seconds 5
  }

  if (-not $Ready) {
    throw "Wazuh manager did not report analysisd and logcollector as running."
  }

  Write-Host "Generating fresh demo traffic through Docker/Nginx..."
  Push-Location $ProjectRoot
  try {
    python scripts\generate_baseline.py http://127.0.0.1:8080
    if ($LASTEXITCODE -ne 0) {
      throw "Baseline traffic generation failed."
    }
    python scripts\run_attack.py http://127.0.0.1:8080
    if ($LASTEXITCODE -ne 0) {
      throw "Attack traffic generation failed."
    }
    python scripts\summarize_events.py
    if ($LASTEXITCODE -ne 0) {
      throw "Event summary failed."
    }
  } finally {
    Pop-Location
  }
}

Write-Host ""
Write-Host "Demo app:        http://127.0.0.1:8080/"
Write-Host "Wazuh dashboard: https://localhost/"
Write-Host "Wazuh login:     admin / SecretPassword"
Write-Host ""
Write-Host "If the Wazuh dashboard is still loading, wait a few minutes and refresh."
