# Shared helpers for the Chaos Monkey tests. tools/build-chaos.mjs copies the Base region and every region a test names
# on its "# uses:" line into that test's detect.ps1, because Intune runs one self-contained file.
# Everything here only reads: registry, event logs, LDAP, SYSVOL files, and network answers. Nothing is written anywhere.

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

#region Reg
# A registry value, or $null when the key or value is missing.
function Get-RegValue {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name)
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return $item.$Name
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

#region Sysvol
# GPOs linked (and enabled) on the domain root and the Domain Controllers OU, as SYSVOL folder paths. This is the
# policy as written in SYSVOL, not what a DC applied (security filtering and WMI filters are not evaluated).
function Get-DcGpoPath {
    param([Parameter(Mandatory = $true)]$Context)
    $paths = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($dn in @($Context.DomainDn, "OU=Domain Controllers,$($Context.DomainDn)")) {
        $o = @(Find-AdObject -SearchBase $dn -Filter '(objectClass=*)' -Property 'gplink' -Scope Base)
        if ($o.Count -eq 0 -or -not $o[0].gplink) { continue }
        foreach ($m in [regex]::Matches([string]$o[0].gplink, '\[LDAP://[Cc][Nn]=(\{[0-9A-Fa-f-]+\}),[^;]*;(\d+)\]')) {
            if ([int]$m.Groups[2].Value -band 1) { continue }
            $p = "\\$($Context.DnsDomain)\SYSVOL\$($Context.DnsDomain)\Policies\$($m.Groups[1].Value)"
            if (-not $paths.Contains($p)) { $paths.Add($p) }
        }
    }
    return $paths
}

# Lines of a GPO's security template (GptTmpl.inf), or an empty list.
function Get-GpoSecurityLine {
    param([Parameter(Mandatory = $true)][string]$GpoPath)
    $f = Join-Path -Path $GpoPath -ChildPath 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    return @(Get-Content -LiteralPath $f)
}

# Entries of a GPO's Machine\Registry.pol (key, value name, type, data).
function Get-GpoRegistryPol {
    param([Parameter(Mandatory = $true)][string]$GpoPath)
    $f = Join-Path -Path $GpoPath -ChildPath 'Machine\Registry.pol'
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    $b = [System.IO.File]::ReadAllBytes($f)
    if ($b.Length -lt 8 -or [System.Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return @() }
    $i = 8
    $readText = {
        $start = $script:polPos
        while ($script:polPos + 1 -lt $b.Length -and -not ($b[$script:polPos] -eq 0 -and $b[$script:polPos + 1] -eq 0)) { $script:polPos += 2 }
        $t = [System.Text.Encoding]::Unicode.GetString($b, $start, $script:polPos - $start)
        $script:polPos += 4  # the terminating null and the ';'
        $t
    }
    $entries = while ($i + 2 -lt $b.Length) {
        $script:polPos = $i + 2  # skip '['
        $key = & $readText
        $name = & $readText
        $type = [BitConverter]::ToUInt32($b, $script:polPos); $script:polPos += 6
        $size = [BitConverter]::ToUInt32($b, $script:polPos); $script:polPos += 6
        $data = if ($type -eq 4 -and $size -ge 4) { [BitConverter]::ToUInt32($b, $script:polPos) } elseif ($type -in 1, 2) { [System.Text.Encoding]::Unicode.GetString($b, $script:polPos, [Math]::Max(0, [int]$size - 2)) } else { $null }
        $script:polPos += [int]$size + 2  # data and ']'
        $i = $script:polPos
        [pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data }
    }
    return @($entries)
}

# Group Policy Preferences registry items of a GPO (Machine\Preferences\Registry\Registry.xml).
function Get-GpoPreferenceRegistry {
    param([Parameter(Mandatory = $true)][string]$GpoPath)
    $f = Join-Path -Path $GpoPath -ChildPath 'Machine\Preferences\Registry\Registry.xml'
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    [xml]$x = Get-Content -LiteralPath $f -Raw
    return @($x.SelectNodes('//Properties') | ForEach-Object { [pscustomobject]@{ Key = $_.key; Name = $_.name; Value = $_.value; Action = $_.action } })
}

# A registry-backed security option set in the DC GPOs ([Registry Values] in GptTmpl.inf), as found per GPO.
function Find-DcGpoRegistryValue {
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Pattern)
    foreach ($g in Get-DcGpoPath -Context $Context) {
        foreach ($line in Get-GpoSecurityLine -GpoPath $g) {
            if ($line -match "^\s*(MACHINE\\[^=]*$Pattern[^=]*)=\s*(\d+),(.*)$") {
                [pscustomobject]@{ Gpo = Split-Path -Path $g -Leaf; Key = $Matches[1]; Value = $Matches[3].Trim('" ') }
            }
        }
    }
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

#region Smb
# SMB2 NEGOTIATE on port 445 with no login (like nmap smb2-security-mode). Returns 'required', 'not required' or
# 'unreachable'.
function Get-SmbSigningMode {
    param([Parameter(Mandatory = $true)][string]$Target)
    $c = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Target, 445, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) { return 'unreachable' }
        $c.EndConnect($iar)
        $s = $c.GetStream()
        $s.ReadTimeout = 5000
        $smb = New-Object -TypeName byte[] -ArgumentList 108
        ([byte[]](0xFE, 0x53, 0x4D, 0x42)).CopyTo($smb, 0)  # SMB2 protocol id
        $smb[4] = 64        # header size
        $smb[14] = 1        # credits requested
        $smb[64] = 36       # NEGOTIATE body size
        $smb[66] = 4        # dialect count
        $smb[68] = 1        # security mode: signing enabled (not required)
        [guid]::NewGuid().ToByteArray().CopyTo($smb, 76)
        ([byte[]](0x02, 0x02, 0x10, 0x02, 0x00, 0x03, 0x02, 0x03)).CopyTo($smb, 100)  # SMB 2.0.2, 2.1, 3.0, 3.0.2
        [byte[]]$packet = [byte[]](0, 0, 0, 108) + $smb
        $s.Write($packet, 0, $packet.Length)
        $buf = New-Object -TypeName byte[] -ArgumentList 512
        $got = 0
        while ($got -lt 72) {
            $n = $s.Read($buf, $got, $buf.Length - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -lt 72 -or $buf[4] -ne 0xFE) { return 'unreachable' }
        if ($buf[4 + 64 + 2] -band 0x02) { return 'required' }
        return 'not required'
    } catch {
        $null = $_
        return 'unreachable'
    } finally {
        $c.Close()
    }
}
#endregion

#region NtlmShare
# Outgoing NTLM blocked by this machine itself (N5 / V2) makes an NTLM probe meaningless.
function Test-OutgoingNtlmBlocked {
    $restrict = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -Name 'RestrictSendingNTLMTraffic'
    $smbBlock = Get-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' -Name 'BlockNTLM'
    return ($restrict -eq 2 -or $smbBlock -eq 1)
}

# Connects to \\<IP>\<share> as this computer (SYSTEM) through WNetAddConnection2, which never prompts. By IP address
# Windows cannot use Kerberos, so the login is NTLM. The connection is dropped again straight away.
# Returns 'accepted', 'refused (<Windows error>)' or 'unreachable (<Windows error>)'.
function Test-NtlmShare {
    param([Parameter(Mandatory = $true)][string]$Address, [string]$Share = 'IPC$')
    if (-not ('ChaosMonkey.Wnet' -as [type])) {
        Add-Type -Namespace ChaosMonkey -Name Wnet -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct NETRESOURCE { public int dwScope; public int dwType; public int dwDisplayType; public int dwUsage; public string lpLocalName; public string lpRemoteName; public string lpComment; public string lpProvider; }
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(ref NETRESOURCE netResource, string secret, string account, int flags);
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
'@
    }
    $unc = "\\$Address\$Share"
    $nr = New-Object -TypeName 'ChaosMonkey.Wnet+NETRESOURCE'
    $nr.lpRemoteName = $unc
    $code = [ChaosMonkey.Wnet]::WNetAddConnection2([ref]$nr, $null, $null, 0)
    if ($code -eq 0) {
        $null = [ChaosMonkey.Wnet]::WNetCancelConnection2($unc, 0, $true)
        return 'accepted'
    }
    if ($code -in 53, 64, 67, 121, 1203, 1231, 1232, 1311) { return "unreachable (Windows error $code)" }
    return "refused (Windows error $code)"
}
#endregion

#region Ldap
Add-Type -AssemblyName System.DirectoryServices.Protocols

# An LDAP bind against one DC. Kind: Anonymous, SimpleFake (a made-up account and random secret, so no real account
# can be locked out), Ntlm (this computer over NTLM). Returns 'ok' or the LDAP error (result code and name).
function Invoke-LdapBind {
    param([Parameter(Mandatory = $true)][string]$Server, [Parameter(Mandatory = $true)][ValidateSet('Anonymous', 'SimpleFake', 'Ntlm')][string]$Kind, [int]$Port = 389, [string]$SearchBase)
    $id = New-Object -TypeName System.DirectoryServices.Protocols.LdapDirectoryIdentifier -ArgumentList $Server, $Port
    $conn = New-Object -TypeName System.DirectoryServices.Protocols.LdapConnection -ArgumentList $id
    $conn.SessionOptions.ProtocolVersion = 3
    $conn.Timeout = [TimeSpan]::FromSeconds(10)
    try {
        switch ($Kind) {
            'Anonymous' { $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Anonymous; $conn.Bind() }
            'SimpleFake' {
                $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Basic
                $secret = [guid]::NewGuid().ToString('N')
                $cred = New-Object -TypeName System.Net.NetworkCredential -ArgumentList ('chaosmonkey-probe-' + [guid]::NewGuid().ToString('N').Substring(0, 8)), $secret
                $conn.Bind($cred)
            }
            'Ntlm' { $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Ntlm; $conn.Bind() }
        }
        if ($SearchBase) {
            $req = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest -ArgumentList $SearchBase, '(objectClass=*)', ([System.DirectoryServices.Protocols.SearchScope]::Base), @('distinguishedName')
            $resp = $conn.SendRequest($req)
            if ($resp.Entries.Count -eq 0) { return 'no entries' }
        }
        return 'ok'
    } catch [System.DirectoryServices.Protocols.LdapException] {
        return "error $($_.Exception.ErrorCode) $($_.Exception.Message)"
    } catch [System.DirectoryServices.Protocols.DirectoryOperationException] {
        return "error $([int]$_.Exception.Response.ResultCode) $($_.Exception.Response.ResultCode)"
    } finally {
        $conn.Dispose()
    }
}
#endregion

#region Http
# One HTTP(S) GET without following redirects. The certificate is always checked; an untrusted one shows as an error.
function Get-HttpAnswer {
    param([Parameter(Mandatory = $true)][string]$Uri, [switch]$UseDefaultCredential)
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Method = 'GET'
    $req.Timeout = 10000
    $req.AllowAutoRedirect = $false
    if ($UseDefaultCredential) { $req.UseDefaultCredentials = $true }
    $resp = $null
    try {
        $resp = $req.GetResponse()
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { return [pscustomobject]@{ Status = 0; Error = [string]$_.Exception.Status; Auth = @(); Location = $null } }
    }
    try {
        $auth = @($resp.Headers.GetValues('WWW-Authenticate') | Where-Object { $_ })
        [pscustomobject]@{ Status = [int]$resp.StatusCode; Error = $null; Auth = $auth; Location = $resp.Headers['Location'] }
    } finally {
        $resp.Close()
    }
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

#region Sync
# Entra Connect / Cloud Sync accounts in AD: MSOL_ connector accounts, the ADSyncMSA gMSA and the Cloud Sync gMSA.
function Get-SyncAccount {
    param([Parameter(Mandatory = $true)]$Context)
    Find-AdObject -SearchBase $Context.DomainDn -Filter '(|(sAMAccountName=MSOL_*)(sAMAccountName=ADSyncMSA*)(sAMAccountName=provAgentgMSA*))' -Property 'samaccountname', 'description', 'objectsid', 'msds-groupmsamembership' -WithAcl
}

# Host names of the sync servers: from the MSOL_ account description ("running on computer X") and from the computers
# allowed to use a sync gMSA.
function Get-SyncServer {
    param([Parameter(Mandatory = $true)]$Context)
    $names = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($a in Get-SyncAccount -Context $Context) {
        if ([string]$a.description -match 'running on computer (\S+)') { $names.Add($Matches[1].Trim('.')) }
        if ($a.'msds-groupmsamembership') {
            $sd = New-Object -TypeName System.DirectoryServices.ActiveDirectorySecurity
            $sd.SetSecurityDescriptorBinaryForm([byte[]]$a.'msds-groupmsamembership')
            foreach ($rule in $sd.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
                $c = @(Find-AdObject -SearchBase $Context.DomainDn -Filter "(&(objectCategory=computer)(objectSid=$($rule.IdentityReference.Value)))" -Property 'dnshostname')
                if ($c.Count -gt 0 -and $c[0].dnshostname) { $names.Add([string]$c[0].dnshostname) }
            }
        }
    }
    return @($names | Sort-Object -Unique)
}
#endregion

#region Laps
# The Windows LAPS policy in force: the first policy root that has any value (CSP, then Group Policy, then local
# config, then legacy Microsoft LAPS), as Windows LAPS itself picks it. $null when no root has a value.
function Get-LapsPolicy {
    $roots = @(
        @{ Name = 'Intune (CSP)'; Path = 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' },
        @{ Name = 'Group Policy'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' },
        @{ Name = 'Local configuration'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config' },
        @{ Name = 'Legacy Microsoft LAPS'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' }
    )
    foreach ($root in $roots) {
        $item = Get-ItemProperty -Path $root.Path -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        $values = @{}
        foreach ($p in $item.PSObject.Properties) { if ($p.Name -notlike 'PS*') { $values[$p.Name] = $p.Value } }
        if ($values.Count -eq 0) { continue }
        return [pscustomobject]@{ Source = $root.Name; Legacy = ($root.Name -like 'Legacy*'); Values = $values }
    }
    return $null
}

# A LAPS setting from the policy, or its Windows default when the policy leaves it out.
function Get-LapsSetting {
    param([Parameter(Mandatory = $true)]$Policy, [Parameter(Mandatory = $true)][string]$Name, $Default)
    if ($Policy.Values.ContainsKey($Name)) { return $Policy.Values[$Name] }
    return $Default
}
#endregion

#region Pki
# Certificate templates published on at least one enterprise CA, with what the ESC checks need. Templates no CA
# publishes cannot be enrolled in, so they are left out.
function Get-PublishedTemplate {
    param([Parameter(Mandatory = $true)]$Context)
    $byName = @{}
    foreach ($ca in Get-EnterpriseCa -Context $Context) {
        foreach ($t in @($ca.certificatetemplates)) {
            if (-not $t) { continue }
            if (-not $byName.ContainsKey([string]$t)) { $byName[[string]$t] = @() }
            $byName[[string]$t] += [string]$ca.cn
        }
    }
    $enrollGuids = @([guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55', [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2')
    $low = Get-LowPrivilegeSid -Context $Context
    $props = 'name', 'displayname', 'pkiextendedkeyusage', 'mspki-certificate-application-policy', 'mspki-certificate-name-flag', 'mspki-enrollment-flag', 'mspki-ra-signature', 'mspki-template-schema-version'
    foreach ($t in Find-AdObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$($Context.ConfigDn)" -Filter '(objectClass=pKICertificateTemplate)' -Property $props -Scope OneLevel -WithAcl) {
        if (-not $byName.ContainsKey([string]$t.name)) { continue }
        $acl = Get-AdAclRule -AdObject $t
        $enrollers = @(foreach ($r in $acl.Rules) {
            $er = [System.DirectoryServices.ActiveDirectoryRights]
            $isEnroll = ($r.ActiveDirectoryRights -band $er::GenericAll) -or (($r.ActiveDirectoryRights -band $er::ExtendedRight) -and ($r.ObjectType -eq [guid]::Empty -or $enrollGuids -contains $r.ObjectType))
            if ($isEnroll) { $r.IdentityReference.Value }
        }) | Sort-Object -Unique
        $eku = @(@($t.pkiextendedkeyusage) + @($t.'mspki-certificate-application-policy') | Where-Object { $_ } | Sort-Object -Unique)
        [pscustomobject]@{
            Name            = [string]$t.name
            Cas             = $byName[[string]$t.name] -join ', '
            Eku             = $eku
            SuppliesSubject = ([int64]$t.'mspki-certificate-name-flag' -band 1) -ne 0
            Approval        = ([int64]$t.'mspki-enrollment-flag' -band 2) -ne 0
            NoSecurityExt   = ([int64]$t.'mspki-enrollment-flag' -band 0x80000) -ne 0
            RaSignatures    = [int]$t.'mspki-ra-signature'
            Schema          = [int]$t.'mspki-template-schema-version'
            Enrollers       = @($enrollers)
            LowEnrollers    = @($enrollers | Where-Object { $low -contains $_ })
            Acl             = $acl
        }
    }
}

# True when a certificate with these usages can be used to sign in (client auth, PKINIT, smart card, any purpose, or
# no usage at all).
function Test-LoginEku {
    param([AllowEmptyCollection()][string[]]$Eku = @())
    if ($Eku.Count -eq 0) { return $true }
    return [bool]($Eku | Where-Object { $_ -in '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0' })
}

# Names for a list of SIDs, comma separated.
function Format-SidList {
    param([AllowEmptyCollection()][string[]]$Sid = @())
    (@($Sid) | ForEach-Object { Resolve-SidName -Sid $_ }) -join ', '
}
#endregion

#region Event
# Events from a log since a date, or an empty list when there are none (Get-WinEvent throws on no match).
function Get-RecentEvent {
    param([Parameter(Mandatory = $true)][string]$LogName, [Parameter(Mandatory = $true)][int[]]$Id, [Parameter(Mandatory = $true)][DateTime]$Since, [int]$MaxEvents = 500)
    try {
        return @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Id; StartTime = $Since } -MaxEvents $MaxEvents -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound|NoMatchingLogsFound') { return @() }
        throw
    }
}
#endregion
