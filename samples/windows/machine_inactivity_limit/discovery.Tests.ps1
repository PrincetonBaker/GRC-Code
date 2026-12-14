BeforeAll {
    . (Join-Path $PSScriptRoot 'discovery.ps1')
}

Describe 'Get-InactivityStatus' {
    It 'passes through a 900 second limit' {
        Mock Get-ItemProperty { [pscustomobject]@{ InactivityTimeoutSecs = 900 } }
        $r = Get-InactivityStatus
        $r.InactivityTimeoutSeconds | Should -Be 900
        $r.InactivityLockEnabled | Should -BeTrue
    }

    It 'treats a zero limit as not set' {
        Mock Get-ItemProperty { [pscustomobject]@{ InactivityTimeoutSecs = 0 } }
        $r = Get-InactivityStatus
        $r.InactivityTimeoutSeconds | Should -Be 99999
        $r.InactivityLockEnabled | Should -BeFalse
    }

    It 'treats a missing value as not set' {
        Mock Get-ItemProperty { throw 'Property InactivityTimeoutSecs does not exist' }
        $r = Get-InactivityStatus
        $r.InactivityTimeoutSeconds | Should -Be 99999
    }

    It 'prints one line of JSON with both settings' {
        Mock Get-ItemProperty { [pscustomobject]@{ InactivityTimeoutSecs = 600 } }
        $json = Get-InactivityStatus | ConvertTo-Json -Compress
        $json | Should -Be '{"InactivityTimeoutSeconds":600,"InactivityLockEnabled":true}'
    }
}
