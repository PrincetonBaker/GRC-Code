<#
.SYNOPSIS
    Intune custom compliance discovery for NIST 800-53 AC-11 (session lock).
.DESCRIPTION
    Reads the machine inactivity limit that the Policy CSP setting
    LocalPoliciesSecurityOptions/InteractiveLogon_MachineInactivityLimit writes, and
    prints one line of JSON. An unset or zero limit is reported as 99999 so the
    LessEquals rule fails. Read-only.
#>

$PolicyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

function Get-InactivityStatus {
    [CmdletBinding()]
    param([string]$Path = $PolicyKey)

    $seconds = 99999
    try {
        $item = Get-ItemProperty -Path $Path -Name 'InactivityTimeoutSecs' -ErrorAction Stop
        $value = [int64]$item.InactivityTimeoutSecs
        if ($value -gt 0) { $seconds = $value }
    }
    catch {
        Write-Verbose "InactivityTimeoutSecs not readable: $($_.Exception.Message)"
    }

    [ordered]@{
        InactivityTimeoutSeconds = $seconds
        InactivityLockEnabled    = ($seconds -ne 99999)
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Get-InactivityStatus | ConvertTo-Json -Compress
}
