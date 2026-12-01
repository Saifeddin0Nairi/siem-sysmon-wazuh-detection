<#
.SYNOPSIS
  Turns this Windows PC into a monitored endpoint for the SIEM lab:
  installs Sysmon (lab config) and the Wazuh agent, sends Sysmon events to the
  Wazuh manager, and enables the Windows audit policies the detections need.

.EXAMPLE
  # PowerShell as Administrator, from the repository folder:
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
  .\scripts\01-setup-endpoint.ps1 -ManagerIP 192.168.56.10
#>
[CmdletBinding()]
param(
    [string]$ManagerIP    = "192.168.56.10",
    [string]$AgentName    = "WIN-ENDPOINT-01",
    [string]$WazuhVersion = "4.14.8"
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"   # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Step([string]$Msg) { Write-Host "`n==> $Msg" -ForegroundColor Cyan }
function Ok([string]$Msg)   { Write-Host "    [OK] $Msg" -ForegroundColor Green }
function Warn([string]$Msg) { Write-Host "    [!]  $Msg" -ForegroundColor Yellow }

# --- 0. Pre-checks ------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in PowerShell opened as Administrator."
}

$repo       = Split-Path -Parent $PSScriptRoot
$sysmonConf = Join-Path $repo "sysmon\sysmonconfig-lab.xml"
if (-not (Test-Path $sysmonConf)) { throw "Sysmon config not found: $sysmonConf" }
$work = Join-Path $env:TEMP "siem-lab"
New-Item -ItemType Directory -Force -Path $work | Out-Null

Step "Checking that the Wazuh manager $ManagerIP is reachable"
foreach ($port in 1514, 1515) {
    $test = Test-NetConnection -ComputerName $ManagerIP -Port $port -WarningAction SilentlyContinue
    if ($test.TcpTestSucceeded) { Ok "TCP $port is open" }
    else { throw "Cannot reach $ManagerIP on TCP $port. Start the Wazuh VM and check the host-only network (ip a on the VM)." }
}

# --- 1. Sysmon ------------------------------------------------------------------
Step "Installing Sysmon with the lab configuration"
$sysmonSvc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmonSvc) {
    $sysmonExe = Join-Path $env:windir ($sysmonSvc.Name + ".exe")
    & $sysmonExe -c $sysmonConf
    Ok "Sysmon was already installed: configuration updated"
} else {
    Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$work\Sysmon.zip" -UseBasicParsing
    Expand-Archive -Path "$work\Sysmon.zip" -DestinationPath "$work\Sysmon" -Force
    & "$work\Sysmon\Sysmon64.exe" -accepteula -i $sysmonConf
    Start-Sleep -Seconds 3
    $sysmonSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if (-not $sysmonSvc -or $sysmonSvc.Status -ne "Running") { throw "Sysmon did not start. Read the Sysmon output above." }
    Ok "Sysmon installed and running"
}

# --- 2. Wazuh agent -------------------------------------------------------------
Step "Installing the Wazuh agent $WazuhVersion (must match the manager version)"
$wazuhSvc = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
if (-not $wazuhSvc) {
    $msi = "$work\wazuh-agent-$WazuhVersion-1.msi"
    Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi" -OutFile $msi -UseBasicParsing
    $msiArgs = "/i `"$msi`" /q WAZUH_MANAGER=`"$ManagerIP`" WAZUH_AGENT_NAME=`"$AgentName`""
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw "Wazuh agent install failed (msiexec exit code $($proc.ExitCode))." }
    Ok "Wazuh agent installed and enrolled as $AgentName"
} else {
    Ok "Wazuh agent was already installed"
}

# --- 3. Forward the Sysmon channel ---------------------------------------------
Step "Sending Sysmon events to Wazuh (ossec.conf)"
$ossecConf = Join-Path ${env:ProgramFiles(x86)} "ossec-agent\ossec.conf"
$conf = Get-Content -Path $ossecConf -Raw
if ($conf -notmatch "Microsoft-Windows-Sysmon/Operational") {
    $block = @"
  <!-- SIEM lab: Sysmon telemetry -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

</ossec_config>
"@
    $end  = "</ossec_config>"
    $idx  = $conf.LastIndexOf($end)
    $conf = $conf.Substring(0, $idx) + $block + $conf.Substring($idx + $end.Length)
    Set-Content -Path $ossecConf -Value $conf -Encoding ASCII
    Ok "Sysmon channel added to ossec.conf"
} else {
    Ok "Sysmon channel already configured"
}

# --- 4. Audit policies (language independent GUIDs) ---------------------------
Step "Enabling the Windows audit policies used by the default rules"
$policies = [ordered]@{
    "Logon"                     = "{0CCE9215-69AE-11D9-BED3-505054503030}"
    "User Account Management"   = "{0CCE9235-69AE-11D9-BED3-505054503030}"
    "Security Group Management" = "{0CCE9237-69AE-11D9-BED3-505054503030}"
}
foreach ($name in $policies.Keys) {
    $guid = $policies[$name]
    & auditpol.exe /set "/subcategory:$guid" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "$name : success and failure" } else { Warn "Could not set $name" }
}

# --- 5. Start the agent -------------------------------------------------------------
Step "Restarting the Wazuh agent"
Restart-Service -Name "WazuhSvc"
Start-Sleep -Seconds 8
$status = (Get-Service -Name "WazuhSvc").Status
if ($status -eq "Running") { Ok "Wazuh agent is running" } else { Warn "Wazuh agent status: $status" }

$agentLog = Join-Path ${env:ProgramFiles(x86)} "ossec-agent\ossec.log"
Write-Host "`nLast agent log lines (look for 'Connected to the server'):" -ForegroundColor Cyan
Get-Content -Path $agentLog -Tail 10

Write-Host "`nDone. In the dashboard (Agents), '$AgentName' should be Active within a minute." -ForegroundColor Green
Write-Host "Next step: .\scripts\02-simulate-attacks.ps1" -ForegroundColor Green
