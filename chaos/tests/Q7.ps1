# uses: Reg
# An ML-KEM group must be among the TLS key exchange groups Windows offers (Get-TlsEccCurve) or in the ECC Curve Order
# policy. Off by default; Windows 11 24H2/25H2 need OS build .8514 or later for it.
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int](Get-RegValue -Path $cv -Name 'CurrentBuildNumber')
$ubr = [int](Get-RegValue -Path $cv -Name 'UBR')
Add-Detail "OS build $build.$ubr"
$curves = @()
try { $curves = @(Get-TlsEccCurve -ErrorAction Stop | ForEach-Object { [string]$_ }) } catch { Add-Detail "Get-TlsEccCurve: $($_.Exception.Message)" }
$policy = @(Get-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -Name 'EccCurves') | Where-Object { $_ } | ForEach-Object { [string]$_ }
Add-Detail "Groups offered: $(if ($curves.Count) { $curves -join ', ' } else { 'none read' })"
Add-Detail "ECC Curve Order policy: $(if (@($policy).Count) { @($policy) -join ', ' } else { 'not set' })"
$pq = @(@($curves) + @($policy) | Where-Object { $_ -match 'ml-?kem' } | Sort-Object -Unique)
if ($pq.Count -gt 0) { Write-Verdict -Verdict 'PASS' -Summary "post-quantum key exchange is on: $($pq -join ', ')." }
$available = ($build -ge 28000) -or (($build -eq 26100 -or $build -eq 26200) -and $ubr -ge 8514)
if ($available) { Write-Verdict -Verdict 'FAIL' -Summary 'this build has the ML-KEM groups but none is turned on (add x25519_mlkem768 to the ECC Curve Order policy).' }
Write-Verdict -Verdict 'FAIL' -Summary "OS build $build.$ubr has no ML-KEM TLS groups yet; it needs .8514 or later, then the ECC Curve Order policy."
