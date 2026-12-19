# STT - Chaos - Q2 TLS 1.3 hybrid key exchange offered
# Active probe (Post-quantum). Proves: The CA web servers agree to a post-quantum hybrid key exchange (X25519MLKEM768) over TLS 1.3.
# Chaos Monkey test from HeatMap 360. It only reads and asks: it never changes this machine or any other.
# Exit 0 = PASS (proved hardened). Exit 1 = FAIL or COULD NOT TEST. The first line of output is the verdict.
# Built from chaos/tests/Q2.ps1 and chaos/lib.ps1 in r360 by tools/build-chaos.mjs.

#region Base
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$script:Detail = New-Object -TypeName System.Collections.Generic.List[string]

# One line of detail under the verdict.
function Add-Detail {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $script:Detail.Add($Text)
}

# Prints the verdict and the details (Intune keeps about 2,000 characters) and ends the script. Only PASS exits 0, so
# FAIL and COULD NOT TEST never show a machine as hardened.
function Write-Verdict {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'FAIL', 'COULD NOT TEST')][string]$Verdict,
        [Parameter(Mandatory = $true)][string]$Summary
    )
    $text = (@("$Verdict ${script:ChaosId}: $Summary") + @($script:Detail)) -join "`n"
    if ($text.Length -gt 2000) { $text = $text.Substring(0, 1980) + "`n... (cut)" }
    Write-Output $text
    if ($Verdict -eq 'PASS') { exit 0 }
    exit 1
}

# Probes and AD checks need a machine joined to an AD domain.
function Test-DomainJoined {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    return [bool]$cs.PartOfDomain
}
#endregion

#region Ad
# Naming contexts and SIDs of this machine's domain and forest, read with the computer account (SYSTEM).
function Get-AdContext {
    $rootDse = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList 'LDAP://RootDSE'
    $domainDn = [string]$rootDse.Properties['defaultNamingContext'][0]
    $forestDn = [string]$rootDse.Properties['rootDomainNamingContext'][0]
    $sidOf = {
        param($Dn)
        $e = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$Dn"
        (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$e.Properties['objectSid'][0]), 0).Value
    }
    $domainSid = & $sidOf $domainDn
    $forestSid = if ($forestDn -eq $domainDn) { $domainSid } else { & $sidOf $forestDn }
    [pscustomobject]@{
        DomainDn  = $domainDn
        ConfigDn  = [string]$rootDse.Properties['configurationNamingContext'][0]
        SchemaDn  = [string]$rootDse.Properties['schemaNamingContext'][0]
        ForestDn  = $forestDn
        DnsDomain = (($domainDn -split ',') | ForEach-Object { $_ -replace '^DC=', '' }) -join '.'
        DomainSid = $domainSid
        ForestSid = $forestSid
    }
}

# LDAP search. Returns one object per entry with lower-case attribute names; single values are unwrapped.
function Find-AdObject {
    param(
        [Parameter(Mandatory = $true)][string]$SearchBase,
        [Parameter(Mandatory = $true)][string]$Filter,
        [string[]]$Property = @('distinguishedname'),
        [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree',
        [int]$SizeLimit = 0,
        [switch]$WithAcl
    )
    $root = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList "LDAP://$SearchBase"
    $props = @($Property)
    if ($WithAcl) { $props += 'ntsecuritydescriptor' }
    $searcher = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList $root, $Filter, $props, ([System.DirectoryServices.SearchScope]::$Scope)
    $searcher.PageSize = 500
    if ($SizeLimit -gt 0) { $searcher.SizeLimit = $SizeLimit }
    if ($WithAcl) { $searcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl -bor [System.DirectoryServices.SecurityMasks]::Owner }
    $found = $searcher.FindAll()
    try {
        foreach ($r in $found) {
            $o = [ordered]@{}
            foreach ($p in $r.Properties.PropertyNames) {
                $v = $r.Properties[$p]
                if ($v.Count -eq 1) { $o[$p] = $v[0] } else { $o[$p] = @($v) }
            }
            if (-not $o.Contains('distinguishedname')) { $o['distinguishedname'] = ($r.Path -replace '^LDAP://([^/]+/)?', '') }
            [pscustomobject]$o
        }
    } finally {
        $found.Dispose()
    }
}

# Domain controllers (writable and read-only) with their DNS names.
function Get-DomainController {
    param([Parameter(Mandatory = $true)]$Context)
    Find-AdObject -SearchBase $Context.DomainDn -Filter '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))' -Property 'dnshostname', 'name', 'operatingsystem', 'objectsid'
}

# A readable name for a SID, or the SID itself when it cannot be translated.
function Resolve-SidName {
    param([Parameter(Mandatory = $true)][string]$Sid)
    try {
        return (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $Sid).Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        $null = $_
        return $Sid
    }
}

# Groups any signed-in user (or anonymous) is part of. A right held by one of these is open to everyone.
function Get-LowPrivilegeSid {
    param([Parameter(Mandatory = $true)]$Context)
    @('S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546', "$($Context.DomainSid)-513", "$($Context.DomainSid)-514", "$($Context.DomainSid)-515")
}

# Admin-level principals that may hold any right on directory objects.
function Get-AdminSid {
    param([Parameter(Mandatory = $true)]$Context)
    @('S-1-5-18', 'S-1-5-9', 'S-1-5-10', 'S-1-3-0', 'S-1-5-32-544', 'S-1-5-32-548', "$($Context.DomainSid)-512", "$($Context.DomainSid)-516", "$($Context.DomainSid)-521",
        "$($Context.ForestSid)-518", "$($Context.ForestSid)-519", "$($Context.ForestSid)-498", "$($Context.DomainSid)-526", "$($Context.ForestSid)-527")
}

# The access rules of an object's nTSecurityDescriptor (read with -WithAcl), with SIDs, skipping rules that only apply
# to child objects unless -IncludeInheritOnly. Returns the descriptor too, for owner and inheritance checks.
function Get-AdAclRule {
    param([Parameter(Mandatory = $true)]$AdObject, [switch]$IncludeInheritOnly)
    $sd = New-Object -TypeName System.DirectoryServices.ActiveDirectorySecurity
    $sd.SetSecurityDescriptorBinaryForm([byte[]]$AdObject.ntsecuritydescriptor)
    $rules = foreach ($rule in $sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (-not $IncludeInheritOnly -and ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        $rule
    }
    [pscustomobject]@{ Descriptor = $sd; Owner = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; Rules = @($rules) }
}

# True when the rule lets its holder change the object: full control, change permissions or owner, write every
# property, write one of the listed properties, or (with -CreateChild) create objects inside a container.
function Test-WriteRule {
    param([Parameter(Mandatory = $true)]$Rule, [guid[]]$PropertyGuid = @(), [switch]$CreateChild)
    $r = [System.DirectoryServices.ActiveDirectoryRights]
    $rights = $Rule.ActiveDirectoryRights
    if ($rights -band ($r::GenericAll -bor $r::WriteDacl -bor $r::WriteOwner)) { return $true }
    $anyType = $Rule.ObjectType -eq [guid]::Empty
    if (($rights -band $r::WriteProperty) -and ($anyType -or ($PropertyGuid -contains $Rule.ObjectType))) { return $true }
    if ($CreateChild -and ($rights -band $r::CreateChild)) { return $true }
    return $false
}

# schemaIDGUID of an attribute or class by its LDAP name, or $null when the schema does not have it.
function Get-SchemaGuid {
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$LdapName)
    $s = @(Find-AdObject -SearchBase $Context.SchemaDn -Filter "(lDAPDisplayName=$LdapName)" -Property 'schemaidguid' -Scope OneLevel)
    if ($s.Count -eq 0) { return $null }
    return [guid][byte[]]$s[0].schemaidguid
}

# A FILETIME attribute as a UTC date, or $null when it is empty or never set.
function ConvertFrom-FileTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    $n = [int64]$Value
    if ($n -le 0 -or $n -ge [int64]::MaxValue) { return $null }
    return [DateTime]::FromFileTimeUtc($n)
}

# The SID string of an object read with the objectsid attribute.
function ConvertTo-SidString {
    param([Parameter(Mandatory = $true)]$Bytes)
    (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList ([byte[]]$Bytes), 0).Value
}
#endregion

#region Net
# The first IPv4 address of a host name, or $null.
function Resolve-HostIPv4 {
    param([Parameter(Mandatory = $true)][string]$Name)
    try {
        $a = [System.Net.Dns]::GetHostAddresses($Name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
        if ($a) { return $a.IPAddressToString }
    } catch {
        $null = $_
    }
    return $null
}

# True when a TCP port accepts a connection within the timeout.
function Test-TcpPort {
    param([Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][int]$Port, [int]$TimeoutMs = 2000)
    $c = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Target, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($iar)
        return $true
    } catch {
        $null = $_
        return $false
    } finally {
        $c.Close()
    }
}
#endregion

#region Ca
# Enterprise CAs published in AD, with their host names, published templates and CES addresses.
function Get-EnterpriseCa {
    param([Parameter(Mandatory = $true)]$Context)
    Find-AdObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$($Context.ConfigDn)" -Filter '(objectClass=pKIEnrollmentService)' -Property 'cn', 'dnshostname', 'certificatetemplates', 'mspki-enrollment-servers' -Scope OneLevel
}

# A DWORD from a CA's configuration, read with certutil over the CA's own (DCOM) interface, as this computer.
# Returns $null when the CA does not answer.
function Get-CaRegistryDword {
    param([Parameter(Mandatory = $true)]$Ca, [Parameter(Mandatory = $true)][string]$Name)
    $config = "$($Ca.dnshostname)\$($Ca.cn)"
    $out = & certutil.exe -config $config -getreg $Name 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { return $null }
    if ($out -match 'REG_DWORD\s*=\s*[0-9a-fA-F]+\s*\((\d+)\)') { return [int64]$Matches[1] }
    if ($out -match 'REG_DWORD\s*=\s*([0-9a-fA-F]+)') { return [Convert]::ToInt64($Matches[1], 16) }
    return $null
}
#endregion

$script:ChaosId = 'Q2'
try {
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
} catch {
    Write-Verdict -Verdict 'COULD NOT TEST' -Summary "the test stopped: $($_.Exception.Message)"
}
