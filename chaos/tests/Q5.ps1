# uses: Reg
# Reads the SCHANNEL protocol keys. A value that is not set means the Windows default, which still allows TLS 1.0 and
# 1.1 on Windows 11 24H2 and 25H2, so only an explicit Enabled = 0 passes.
$base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
$notOff = @()
foreach ($p in 'TLS 1.0', 'TLS 1.1') {
    foreach ($role in 'Client', 'Server') {
        $v = Get-RegValue -Path "$base\$p\$role" -Name 'Enabled'
        Add-Detail "$p $role Enabled = $(if ($null -eq $v) { 'not set (Windows default)' } else { $v })"
        if ($null -eq $v -or [int64]$v -ne 0) { $notOff += "$p $role" }
    }
}
if ($notOff.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "not turned off: $($notOff -join ', ')." }
Write-Verdict -Verdict 'PASS' -Summary 'TLS 1.0 and 1.1 are off for client and server.'
