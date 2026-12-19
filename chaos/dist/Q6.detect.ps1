# STT - Chaos - Q6 Windows has the post-quantum algorithms
# Configuration check: this machine (Post-quantum). Proves: This machine can use ML-KEM and ML-DSA, and TLS 1.3 is on.
# Chaos Monkey test from HeatMap 360. It only reads and asks: it never changes this machine or any other.
# Exit 0 = PASS (proved hardened). Exit 1 = FAIL or COULD NOT TEST. The first line of output is the verdict.
# Built from chaos/tests/Q6.ps1 and chaos/lib.ps1 in r360 by tools/build-chaos.mjs.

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

$script:ChaosId = 'Q6'
try {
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
} catch {
    Write-Verdict -Verdict 'COULD NOT TEST' -Summary "the test stopped: $($_.Exception.Message)"
}
