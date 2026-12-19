# uses: Ad, Ca, Net
# Sends a TLS 1.3 ClientHello that offers only the hybrid group X25519MLKEM768 (0x11EC) and no key share to port 443 of
# each CA host found in AD. A server that supports the group answers with a HelloRetryRequest naming it; one that does
# not refuses or picks TLS 1.2. No login, no key exchange: the connection closes after the server's first answer.
if (-not (Test-DomainJoined)) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'this machine is not joined to an AD domain.' }
$ctx = Get-AdContext
$hosts = @(Get-EnterpriseCa -Context $ctx | ForEach-Object { [string]$_.dnshostname } | Where-Object { $_ } | Sort-Object -Unique)
$hrr = 'CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C'
$u16 = { param([int]$v) [byte[]](($v -shr 8) -band 0xFF, $v -band 0xFF) }
$ext = { param([int]$type, [byte[]]$data) [byte[]]((& $u16 $type) + (& $u16 $data.Length) + $data) }
$probe = {
    param([string]$Name)
    $rng = New-Object -TypeName System.Security.Cryptography.RNGCryptoServiceProvider
    $rand = New-Object -TypeName byte[] -ArgumentList 64
    $rng.GetBytes($rand)
    $sni = [Text.Encoding]::ASCII.GetBytes($Name)
    $exts = [byte[]]@()
    $exts += & $ext 0x0000 ([byte[]]((& $u16 ($sni.Length + 3)) + 0 + (& $u16 $sni.Length) + $sni))
    $exts += & $ext 0x002b ([byte[]](2, 0x03, 0x04))
    $exts += & $ext 0x000a ([byte[]](0, 2, 0x11, 0xEC))
    $exts += & $ext 0x000d ([byte[]](0, 14, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x04, 0x01))
    $exts += & $ext 0x0033 ([byte[]](0, 0))
    $body = [byte[]](0x03, 0x03) + $rand[0..31] + [byte[]](32) + $rand[32..63] + [byte[]](0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 1, 0) + (& $u16 $exts.Length) + $exts
    $hs = [byte[]](1, 0, (($body.Length -shr 8) -band 0xFF), ($body.Length -band 0xFF)) + $body
    $rec = [byte[]](0x16, 0x03, 0x01) + (& $u16 $hs.Length) + $hs
    $c = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Name, 443, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) { return 'unreachable' }
        $c.EndConnect($iar)
        $s = $c.GetStream(); $s.ReadTimeout = 5000
        $s.Write($rec, 0, $rec.Length)
        $buf = New-Object -TypeName byte[] -ArgumentList 4096
        $n = 0
        while ($n -lt 5 -or $n -lt 5 + ($buf[3] * 256 + $buf[4])) {
            $r = $s.Read($buf, $n, $buf.Length - $n)
            if ($r -le 0 -or $n + $r -ge $buf.Length) { $n += [Math]::Max($r, 0); break }
            $n += $r
        }
        if ($n -lt 5) { return 'closed' }
        if ($buf[0] -eq 0x15) { return "refused (TLS alert $($buf[6]))" }
        if ($buf[0] -ne 0x16 -or $buf[5] -ne 2) { return 'unexpected answer' }
        $random = ($buf[11..42] | ForEach-Object { $_.ToString('X2') }) -join ''
        $p = 43; $p += 1 + $buf[$p]; $p += 3
        $end = $p + 2 + ($buf[$p] * 256 + $buf[$p + 1]); $p += 2
        $version = 0; $group = $null
        while ($p + 4 -le $end -and $p + 4 -le $n) {
            $t = $buf[$p] * 256 + $buf[$p + 1]; $l = $buf[$p + 2] * 256 + $buf[$p + 3]
            if ($t -eq 0x002b) { $version = $buf[$p + 4] * 256 + $buf[$p + 5] }
            if ($t -eq 0x0033 -and $l -ge 2) { $group = $buf[$p + 4] * 256 + $buf[$p + 5] }
            $p += 4 + $l
        }
        if ($version -ne 0x0304) { return 'no TLS 1.3' }
        if ($random -eq $hrr -and $group -eq 0x11EC) { return 'hybrid' }
        return 'TLS 1.3 without the hybrid group'
    } catch {
        return "error: $($_.Exception.Message)"
    } finally {
        $c.Close()
    }
}
$tested = 0; $bad = @()
foreach ($name in $hosts) {
    if (-not (Test-TcpPort -Target $name -Port 443)) { Add-Detail "${name}: nothing on 443"; continue }
    $tested++
    $result = & $probe $name
    Add-Detail "${name}:443 $result"
    if ($result -ne 'hybrid') { $bad += "$name ($result)" }
}
if ($tested -eq 0) { Write-Verdict -Verdict 'COULD NOT TEST' -Summary 'no CA host found in AD answers on port 443.' }
if ($bad.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "no TLS 1.3 hybrid key exchange at $($bad -join ', ')." }
Write-Verdict -Verdict 'PASS' -Summary "$tested HTTPS server(s) agree to X25519MLKEM768 over TLS 1.3."
