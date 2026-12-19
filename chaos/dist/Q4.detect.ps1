# STT - Chaos - Q4 CAs refuse TLS 1.0 and 1.1
# Active probe (Post-quantum). Proves: Certificate enrollment pages only speak current TLS.
# Chaos Monkey test from HeatMap 360. It only reads and asks: it never changes this machine or any other.
# Exit 0 = PASS (proved hardened). Exit 1 = FAIL or COULD NOT TEST. The first line of output is the verdict.
# Built from chaos/tests/Q4.ps1 and chaos/lib.ps1 in r360 by tools/build-chaos.mjs.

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

#region Tls
# Sends one TLS ClientHello for the given version and reads the first answer, without finishing the handshake and
# without any login. The hello is built here byte by byte, so it does not depend on which TLS versions this machine's
# own Schannel allows. Returns 'accepted' (a ServerHello at that version or lower), 'refused' (an alert, a closed or
# reset connection, or no answer) or 'unreachable' (the port does not accept a connection).
function Test-TlsHello {
    param([Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][int]$Port, [Parameter(Mandatory = $true)][ValidateSet('1.0', '1.1', '1.2')][string]$Version)
    $minor = @{ '1.0' = 1; '1.1' = 2; '1.2' = 3 }[$Version]
    $u16 = { param([int]$v) [byte](($v -shr 8) -band 0xff), [byte]($v -band 0xff) }
    $suites = @(0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f, 0x000a)
    if ($minor -eq 3) { $suites = @(0xc030, 0xc02f, 0xc02c, 0xc02b, 0x009d, 0x009c) + $suites }
    $ext = New-Object -TypeName System.Collections.Generic.List[byte]
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Target, [ref]$ip)) {
        $name = [System.Text.Encoding]::ASCII.GetBytes($Target)
        $ext.AddRange([byte[]](@(0, 0) + (& $u16 ($name.Length + 5)) + (& $u16 ($name.Length + 3)) + @(0) + (& $u16 $name.Length) + $name))
    }
    $ext.AddRange([byte[]]@(0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18)) # supported groups
    $ext.AddRange([byte[]]@(0x00, 0x0b, 0x00, 0x02, 0x01, 0x00)) # EC point formats
    if ($minor -eq 3) {
        $sig = @(0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0201, 0x0203)
        $ext.AddRange([byte[]](@(0x00, 0x0d) + (& $u16 (2 * $sig.Count + 2)) + (& $u16 (2 * $sig.Count)) + @($sig | ForEach-Object { & $u16 $_ })))
    }
    $random = New-Object -TypeName byte[] -ArgumentList 32
    $rng = New-Object -TypeName System.Security.Cryptography.RNGCryptoServiceProvider
    $rng.GetBytes($random)
    $rng.Dispose()
    $body = New-Object -TypeName System.Collections.Generic.List[byte]
    $body.AddRange([byte[]]@(3, $minor))
    $body.AddRange($random)
    $body.Add(0) # no session id
    $body.AddRange([byte[]]((& $u16 (2 * $suites.Count)) + @($suites | ForEach-Object { & $u16 $_ })))
    $body.AddRange([byte[]]@(1, 0)) # no compression
    $body.AddRange([byte[]](& $u16 $ext.Count))
    $body.AddRange($ext)
    $hs = [byte[]](@(1, 0) + (& $u16 $body.Count) + $body.ToArray())
    $hello = [byte[]](@(0x16, 3, 1) + (& $u16 $hs.Length) + $hs)
    $c = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Target, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) { return 'unreachable' }
        $c.EndConnect($iar)
        $s = $c.GetStream()
        $s.ReadTimeout = 5000
        $s.WriteTimeout = 5000
        $s.Write($hello, 0, $hello.Length)
        $buf = New-Object -TypeName byte[] -ArgumentList 11
        $n = 0
        while ($n -lt 11) {
            $r = $s.Read($buf, $n, 11 - $n)
            if ($r -le 0) { break }
            $n += $r
        }
        # Record type 22 (handshake), handshake type 2 (ServerHello), then the version the server picked.
        if ($n -ge 11 -and $buf[0] -eq 0x16 -and $buf[5] -eq 2 -and $buf[9] -eq 3 -and $buf[10] -le $minor) { return 'accepted' }
        return 'refused'
    } catch [System.Net.Sockets.SocketException] {
        return 'unreachable'
    } catch {
        $null = $_
        return 'refused'
    } finally {
        $c.Close()
    }
}

# TLS 1.0 and 1.1 against each target on one port. A TLS 1.2 hello first proves the port speaks TLS; a target that
# does not answer it cannot be judged. Returns the targets that accept an old version, and those that could not be tested.
function Test-LegacyTlsVersion {
    param([Parameter(Mandatory = $true)][string[]]$Targets, [Parameter(Mandatory = $true)][int]$Port, [switch]$SkipClosed)
    $accept = @(); $cannot = @(); $tested = 0
    foreach ($t in $Targets) {
        $modern = Test-TlsHello -Target $t -Port $Port -Version '1.2'
        if ($modern -eq 'unreachable' -and $SkipClosed) { Add-Detail "${t}:${Port}: closed, nothing to test"; continue }
        if ($modern -ne 'accepted') { Add-Detail "${t}:${Port}: TLS 1.2 $modern, so the port cannot be judged"; $cannot += $t; continue }
        $tested++
        $old = foreach ($v in '1.0', '1.1') { $a = Test-TlsHello -Target $t -Port $Port -Version $v; Add-Detail "${t}:${Port}: TLS $v $a"; if ($a -eq 'accepted') { "TLS $v" } }
        if (@($old).Count -gt 0) { $accept += "$t ($(@($old) -join ', '))" }
    }
    [pscustomobject]@{ Accept = $accept; Cannot = $cannot; Tested = $tested }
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

$script:ChaosId = 'Q4'
try {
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
} catch {
    Write-Verdict -Verdict 'COULD NOT TEST' -Summary "the test stopped: $($_.Exception.Message)"
}
