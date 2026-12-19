# uses: Reg
# Windows 11 24H2/25H2 (OS build 26100/26200) got the post-quantum algorithms with KB5067036 (.7019); later releases
# (build 28000 and up) have them too. The CNG ML-KEM and ML-DSA providers are opened (and closed) to prove it, and
# TLS 1.3, which the post-quantum key exchange needs, must not be turned off.
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int](Get-RegValue -Path $cv -Name 'CurrentBuildNumber')
$ubr = [int](Get-RegValue -Path $cv -Name 'UBR')
Add-Detail "OS build $build.$ubr"
$buildOk = ($build -ge 28000) -or (($build -eq 26100 -or $build -eq 26200) -and $ubr -ge 7019)
if (-not $buildOk) { Write-Verdict -Verdict 'FAIL' -Summary "OS build $build.$ubr is older than Windows 11 24H2/25H2 with KB5067036 (.7019)." }
if (-not ('ChaosPqc.Cng' -as [type])) {
    # One line per signature: the build indents every line of a test, which a here-string would not survive.
    $sigs = '[DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] public static extern int BCryptOpenAlgorithmProvider(out IntPtr handle, string algorithm, string implementation, uint flags);',
        '[DllImport("bcrypt.dll")] public static extern int BCryptCloseAlgorithmProvider(IntPtr handle, uint flags);'
    Add-Type -Namespace ChaosPqc -Name Cng -MemberDefinition ($sigs -join "`n")
}
$missing = @()
foreach ($alg in 'ML-KEM', 'ML-DSA') {
    $h = [IntPtr]::Zero
    $st = [ChaosPqc.Cng]::BCryptOpenAlgorithmProvider([ref]$h, $alg, $null, 0)
    Add-Detail "CNG $alg provider: $(if ($st -eq 0) { 'opens' } else { 'NTSTATUS 0x{0:X8}' -f $st })"
    if ($st -eq 0) { $null = [ChaosPqc.Cng]::BCryptCloseAlgorithmProvider($h, 0) } else { $missing += $alg }
}
if ($missing.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "the CNG provider for $($missing -join ' and ') does not open on OS build $build.$ubr." }
$off = @()
foreach ($role in 'Client', 'Server') {
    $v = Get-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\$role" -Name 'Enabled'
    Add-Detail "TLS 1.3 $role Enabled = $(if ($null -eq $v) { 'not set (on by default)' } else { $v })"
    if ($null -ne $v -and [int64]$v -eq 0) { $off += $role }
}
if ($off.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "TLS 1.3 is turned off for the $($off -join ' and ')." }
Write-Verdict -Verdict 'PASS' -Summary "OS build $build.$ubr has ML-KEM and ML-DSA, and TLS 1.3 is on."
