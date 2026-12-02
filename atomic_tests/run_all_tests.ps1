<#
.SYNOPSIS
    Runs all Atomic Red Team tests for the MITRE ATT&CK SOC Detection Lab.
    Requires: invoke-atomicredteam module, local admin rights.
    WARNING: Run ONLY in an isolated lab environment.
#>

param(
    [switch]$Cleanup
)

$techniques = @(
    @{ ID = "T1059.001"; Tests = @(1); Name = "PowerShell Encoded Command" },
    @{ ID = "T1547.001"; Tests = @(1); Name = "Registry Run Key Persistence" },
    @{ ID = "T1078";     Tests = @(1); Name = "Valid Accounts - Local Admin" },
    @{ ID = "T1562.001"; Tests = @(1); Name = "Disable Windows Defender" },
    @{ ID = "T1003.001"; Tests = @(1); Name = "LSASS Memory Dump" }
)

foreach ($t in $techniques) {
    Write-Host "`n[*] Running: $($t.ID) - $($t.Name)" -ForegroundColor Cyan
    
    if ($Cleanup) {
        Invoke-AtomicTest $t.ID -TestNumbers $t.Tests -Cleanup
        Write-Host "[+] Cleanup complete for $($t.ID)" -ForegroundColor Green
    } else {
        Invoke-AtomicTest $t.ID -TestNumbers $t.Tests
        Write-Host "[+] Test complete for $($t.ID). Check Kibana for alerts." -ForegroundColor Green
        Start-Sleep -Seconds 30   # Give Elastic Agent time to ship logs
    }
}

Write-Host "`n[*] All tests complete. Open Kibana Security > Alerts to review." -ForegroundColor Yellow
