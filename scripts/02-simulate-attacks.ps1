<#
.SYNOPSIS
  Safe MITRE ATT&CK simulations for the SIEM lab (Subject 5).
  Every test reproduces the TELEMETRY of a real technique with a harmless action,
  then undoes it. No malware, no credential dumping, no Defender exclusions needed.

.EXAMPLE
  # PowerShell as Administrator, after 01-setup-endpoint.ps1:
  .\scripts\02-simulate-attacks.ps1
#>
[CmdletBinding()]
param([int]$PauseSeconds = 3)

$ErrorActionPreference = "Continue"
$ProgressPreference    = "SilentlyContinue"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in PowerShell opened as Administrator."
}

$repo       = Split-Path -Parent $PSScriptRoot
$sysmonConf = Join-Path $repo "sysmon\sysmonconfig-lab.xml"
$outDir     = Join-Path $repo "results"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$logFile = Join-Path $outDir "simulation-log.csv"
"timestamp_utc,test,technique,expected_rule,status" | Set-Content -Path $logFile -Encoding ASCII

function Invoke-LabTest {
    param(
        [string]$Id,
        [string]$Technique,
        [string]$Expected,
        [scriptblock]$Action
    )
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Write-Host "`n[$Id] $Technique" -ForegroundColor Cyan
    Write-Host "      expected alert: $Expected" -ForegroundColor DarkGray
    try {
        & $Action
        $status = "done"
        Write-Host "      done" -ForegroundColor Green
    } catch {
        $status = "error: " + ($_.Exception.Message -replace "[,`r`n]", " ")
        Write-Host "      $status" -ForegroundColor Yellow
    }
    "$ts,$Id,$Technique,$Expected,$status" | Add-Content -Path $logFile -Encoding ASCII
    Start-Sleep -Seconds $PauseSeconds
}

Write-Host "SIEM lab - safe ATT&CK simulation started at $((Get-Date).ToString('HH:mm:ss'))" -ForegroundColor White

# T01 - PowerShell encoded command (harmless payload)
Invoke-LabTest -Id "T01" -Technique "T1059.001 / T1027 - PowerShell encoded command" -Expected "100100" -Action {
    $payload = 'Write-Output "SIEM lab: encoded command test"'
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -WindowStyle Hidden -EncodedCommand $b64" -Wait
}

# T02 - PowerShell download cradle (downloads the example.com home page, executes nothing)
Invoke-LabTest -Id "T02" -Technique "T1059.001 / T1105 - PowerShell download cradle" -Expected "100101 + 100110" -Action {
    $cmd = '-NoProfile -WindowStyle Hidden -Command "(New-Object Net.WebClient).DownloadString(''https://example.com'') | Out-Null"'
    Start-Process -FilePath "powershell.exe" -ArgumentList $cmd -Wait
}

# T03 - Scheduled task persistence (created, then deleted)
Invoke-LabTest -Id "T03" -Technique "T1053.005 - Scheduled task created" -Expected "100102" -Action {
    & schtasks.exe /create /tn "SIEMLab-Persistence-Test" /tr "cmd.exe /c echo siem-lab" /sc once /st 23:59 /f | Out-Null
    Start-Sleep -Seconds 2
    & schtasks.exe /delete /tn "SIEMLab-Persistence-Test" /f | Out-Null
}

# T04 - Registry Run key persistence (HKCU, value removed right away)
Invoke-LabTest -Id "T04" -Technique "T1547.001 - Registry Run key" -Expected "100103" -Action {
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    New-ItemProperty -Path $runKey -Name "SIEMLabTest" -Value "C:\Windows\System32\notepad.exe" -PropertyType String -Force | Out-Null
    Start-Sleep -Seconds 2
    Remove-ItemProperty -Path $runKey -Name "SIEMLabTest" -ErrorAction SilentlyContinue
}

# T05 - Discovery burst (read-only commands)
Invoke-LabTest -Id "T05" -Technique "T1082 / T1087.001 / T1016 / T1033 - Discovery burst" -Expected "100104 x N + 100105" -Action {
    & whoami.exe /all     | Out-Null
    & hostname.exe        | Out-Null
    & net.exe user        | Out-Null
    & net.exe localgroup  | Out-Null
    & ipconfig.exe /all   | Out-Null
    & tasklist.exe        | Out-Null
    & netstat.exe -ano    | Out-Null
    & route.exe print     | Out-Null
    & arp.exe -a          | Out-Null
    & systeminfo.exe      | Out-Null
}

# T06 - Local account created and added to Administrators (deleted after 2 seconds)
Invoke-LabTest -Id "T06" -Technique "T1136.001 / T1098 - Local admin account created" -Expected "100106 + 100107 (+ default 4720/4732/4726 rules)" -Action {
    $user = "siemlab_tmp"
    $pass = "S1emLab!" + (Get-Random -Minimum 10000 -Maximum 99999)
    $admins = (Get-LocalGroup -SID "S-1-5-32-544").Name   # works on English and French Windows
    & net.exe user $user $pass /add | Out-Null
    & net.exe localgroup "$admins" $user /add | Out-Null
    Start-Sleep -Seconds 2
    & net.exe user $user /delete | Out-Null
}

# T07 - Failed logons, brute-force pattern (unknown account, so nothing can be locked out)
Invoke-LabTest -Id "T07" -Technique "T1110.001 - Repeated failed logons" -Expected "default Wazuh rules for event 4625 (single + multiple failures)" -Action {
    $secret = ConvertTo-SecureString "Wrong-Password-1" -AsPlainText -Force
    $cred   = New-Object System.Management.Automation.PSCredential("siemlab_ghost", $secret)
    for ($i = 1; $i -le 10; $i++) {
        try { Start-Process -FilePath "cmd.exe" -ArgumentList "/c exit" -Credential $cred -WindowStyle Hidden -ErrorAction Stop } catch { }
        Start-Sleep -Milliseconds 300
    }
    for ($i = 1; $i -le 5; $i++) {
        & net.exe use '\\127.0.0.1\IPC$' /user:siemlab_ghost "Wrong-Password-$i" 2>&1 | Out-Null
    }
}

# T08 - Certutil as a LOLBin (encode + decode a harmless text file)
Invoke-LabTest -Id "T08" -Technique "T1140 / T1027 - Certutil encode and decode" -Expected "100108" -Action {
    $file = Join-Path $env:TEMP "siemlab.txt"
    "SIEM lab harmless content" | Out-File -FilePath $file -Encoding ascii
    & certutil.exe -f -encode $file "$file.b64" | Out-Null
    & certutil.exe -f -decode "$file.b64" "$file.dec" | Out-Null
    Remove-Item -Path $file, "$file.b64", "$file.dec" -ErrorAction SilentlyContinue
}

# T09 - Sysmon configuration change (re-applies the same lab config)
Invoke-LabTest -Id "T09" -Technique "T1562.001 - Sysmon configuration changed" -Expected "100109" -Action {
    $svc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $svc) { throw "Sysmon is not installed" }
    & (Join-Path $env:windir ($svc.Name + ".exe")) -c $sysmonConf | Out-Null
}

Write-Host "`nAll tests finished at $((Get-Date).ToString('HH:mm:ss')). Log: $logFile" -ForegroundColor Green
Write-Host "Wait 1-2 minutes, then in the Wazuh dashboard open Threat Hunting > Events and filter:" -ForegroundColor Green
Write-Host "    rule.groups: lab_detections        (custom rules)" -ForegroundColor White
Write-Host "    agent.name: WIN-ENDPOINT-01 and rule.level >= 5   (custom + default rules)" -ForegroundColor White
