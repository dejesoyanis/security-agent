# Registriert den Start von report-agent.exe bei der Anmeldung.
# Die Aufgabe wird nicht automatisch angelegt. Aufruf nach dem Release-Build:
#   powershell -File .\scripts\register-logon-task.ps1 -ExePath (Resolve-Path .\target\release\report-agent.exe)

param(
    [Parameter(Mandatory = $true)]
    [string]$ExePath
)

$resolved = (Resolve-Path $ExePath).Path
$action = New-ScheduledTaskAction -Execute $resolved
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -StartWhenAvailable -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName "Sicherheitsreport" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force
