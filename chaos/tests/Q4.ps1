# uses: Ad, Ca, Tls
# Sends TLS 1.0 and 1.1 hellos (no login) to HTTPS on each enterprise CA. A CA with nothing on port 443 has no web
# enrollment to test.
if (-not (Test-DomainJoined)) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'this machine is not joined to an AD domain.' }
$ctx = Get-AdContext
$targets = @(Get-EnterpriseCa -Context $ctx | ForEach-Object { [string]$_.dnshostname } | Where-Object { $_ } | Sort-Object -Unique)
if ($targets.Count -eq 0) { Write-Verdict -Verdict 'PASS' -Summary 'no enterprise CA is published in AD.' }
$r = Test-LegacyTlsVersion -Targets $targets -Port 443 -SkipClosed
if ($r.Accept.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "$($r.Accept.Count) CA(s) accept old TLS on HTTPS: $($r.Accept -join '; ')." }
if ($r.Cannot.Count -gt 0) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary "HTTPS (443) did not answer TLS 1.2 on $($r.Cannot -join ', '), so old TLS could not be judged there." }
if ($r.Tested -eq 0) { Write-Verdict -Verdict 'PASS' -Summary 'no CA offers HTTPS (no web enrollment), so there is nothing to refuse.' }
Write-Verdict -Verdict 'PASS' -Summary "$($r.Tested) CA(s) with HTTPS refuse TLS 1.0 and 1.1."
