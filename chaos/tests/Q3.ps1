# uses: Ad, Tls
# Sends TLS 1.0 and 1.1 hellos (no login) to LDAPS on each DC. A TLS 1.2 hello first proves LDAPS answers.
if (-not (Test-DomainJoined)) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'this machine is not joined to an AD domain.' }
$ctx = Get-AdContext
$targets = @(Get-DomainController -Context $ctx | ForEach-Object { [string]$_.dnshostname } | Where-Object { $_ })
if ($targets.Count -eq 0) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'no domain controller was found in AD.' }
$r = Test-LegacyTlsVersion -Targets $targets -Port 636
if ($r.Accept.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "$($r.Accept.Count) of $($targets.Count) DCs accept old TLS on LDAPS: $($r.Accept -join '; ')." }
if ($r.Cannot.Count -gt 0) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary "LDAPS (636) did not answer TLS 1.2 on $($r.Cannot -join ', '), so old TLS could not be judged there (no LDAPS certificate?)." }
Write-Verdict -Verdict 'PASS' -Summary "all $($targets.Count) DCs refuse TLS 1.0 and 1.1 on LDAPS."
