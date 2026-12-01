<#
.SYNOPSIS
  Removes any lab artefact left by the simulations. With -Uninstall it also removes
  the Wazuh agent and Sysmon from this PC (do this only after you submit the project).

.EXAMPLE
  .\scripts\03-cleanup.ps1             # remove test artefacts only
  .\scripts\03-cleanup.ps1 -Uninstall  # also uninstall Wazuh agent + Sysmon
#>
[CmdletBinding()]
param([switch]$Uninstall)

$ErrorActionPreference = "Continue"

& schtasks.exe /delete /tn "SIEMLab-Persistence-Test" /f 2>&1 | Out-Null
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "SIEMLabTest" -ErrorAction SilentlyContinue
if (Get-LocalUser -Name "siemlab_tmp" -ErrorAction SilentlyContinue) { Remove-LocalUser -Name "siemlab_tmp" }
Remove-Item -Path (Join-Path $env:TEMP "siemlab*") -Force -ErrorAction SilentlyContinue
Write-Host "[OK] Lab artefacts removed (task, Run key, test user, temp files)" -ForegroundColor Green

if ($Uninstall) {
    $agent = Get-CimInstance -ClassName Win32_Product -Filter "Name='Wazuh Agent'" -ErrorAction SilentlyContinue
    if ($agent) { Invoke-CimMethod -InputObject $agent -MethodName Uninstall | Out-Null; Write-Host "[OK] Wazuh agent removed" -ForegroundColor Green }
    $svc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc) { & (Join-Path $env:windir ($svc.Name + ".exe")) -u force | Out-Null; Write-Host "[OK] Sysmon removed" -ForegroundColor Green }
}
