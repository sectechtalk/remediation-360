# uses: Reg, Ad, Ca
# Finds each enterprise CA in AD whose certificate is signed with ML-DSA (FIPS 204) and builds its chain with Windows'
# own chain engine, online revocation on (the same engine certutil -verify -urlfetch uses). Reads AD and fetches the
# CA's AIA and CRL addresses; writes nothing.
if (-not (Test-DomainJoined)) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'this machine is not joined to an AD domain.' }
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int](Get-RegValue -Path $cv -Name 'CurrentBuildNumber')
$ubr = [int](Get-RegValue -Path $cv -Name 'UBR')
$server = [string](Get-RegValue -Path $cv -Name 'InstallationType') -match 'Server'
Add-Detail "Windows build $build.$ubr$(if ($server) { ' (Server)' })"
# ML-DSA validation: Windows 11 24H2/25H2 from KB5067036 (UBR 7019), Windows Server 2025 from KB5087539 (UBR 32860).
$ready = if ($server) { $build -eq 26100 -and $ubr -ge 32860 } else { ($build -eq 26100 -or $build -eq 26200) -and $ubr -ge 7019 }
if (-not $ready) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary "Windows build $build.$ubr cannot validate ML-DSA. Needs Windows 11 24H2/25H2 with KB5067036 or Windows Server 2025 with KB5087539." }
$ctx = Get-AdContext
$cas = @(Find-AdObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$($ctx.ConfigDn)" -Filter '(objectClass=pKIEnrollmentService)' -Property 'cn', 'cacertificate' -Scope OneLevel)
# DER of the ML-DSA-44/65/87 signature algorithm OIDs (2.16.840.1.101.3.4.3.17, .18, .19), without the last byte.
$oid = [byte[]](0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03)
$isMlDsa = {
    param([byte[]]$Der)
    for ($i = 0; $i -le $Der.Length - 11; $i++) {
        $hit = $true
        for ($j = 0; $j -lt 10; $j++) { if ($Der[$i + $j] -ne $oid[$j]) { $hit = $false; break } }
        if ($hit -and $Der[$i + 10] -ge 0x11 -and $Der[$i + 10] -le 0x13) { return $true }
    }
    return $false
}
$tested = 0; $bad = @()
foreach ($ca in $cas) {
    foreach ($der in @($ca.cacertificate)) {
        if (-not ($der -is [byte[]]) -or -not (& $isMlDsa $der)) { continue }
        $tested++
        $cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
        $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
        $chain.ChainPolicy.UrlRetrievalTimeout = New-Object -TypeName TimeSpan -ArgumentList 0, 0, 15
        $ok = $chain.Build($cert)
        $status = @($chain.ChainStatus | ForEach-Object { [string]$_.Status }) -join ', '
        Add-Detail "$($ca.cn): $($cert.Subject), chain of $($chain.ChainElements.Count): $(if ($ok) { 'valid, revocation checked' } else { $status })"
        if (-not $ok) { $bad += "$($ca.cn) ($status)" }
        $chain.Reset()
    }
}
if ($tested -eq 0) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'no enterprise CA in AD has an ML-DSA certificate.' }
if ($bad.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "the ML-DSA chain does not validate here for $($bad -join '; ')." }
Write-Verdict -Verdict 'PASS' -Summary "$tested ML-DSA CA certificate(s) chain to a trusted root with revocation checked."
