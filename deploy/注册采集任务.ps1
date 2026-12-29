#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('feishu','qq')][string[]]$Send = @(),
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$TaskName = 'OpenHarmony-Public-Advisories'
if ($Remove) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop and remove the collection task')) {
        $Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        if ($Task.Description -ne 'OpenHarmony public advisory collection') { throw 'Unrecognized task ownership' }
        if ($Task.State -eq 'Running') { Stop-ScheduledTask -TaskName $TaskName }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    return
}
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Python = (Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$Monitor = (Resolve-Path -LiteralPath (Join-Path $Root 'monitor.py')).Path
$Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$ArgLine = '-X utf8 -u "' + $Monitor + '" --watch 15'
if ($Send.Count -gt 0) { $ArgLine += ' --send ' + ($Send -join ' ') }
if ($PSCmdlet.ShouldProcess($TaskName, 'Register at next interactive logon')) {
    $Action = New-ScheduledTaskAction -Execute $Python -Argument $ArgLine -WorkingDirectory $Root
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $Identity
    $Principal = New-ScheduledTaskPrincipal -UserId $Identity -LogonType Interactive -RunLevel Limited
    $Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 15)
    Register-ScheduledTask -TaskName $TaskName -Description 'OpenHarmony public advisory collection' -Principal $Principal -Trigger $Trigger -Action $Action -Settings $Settings
}
