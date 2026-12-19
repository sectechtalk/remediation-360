# STT - Chaos - Q7 Post-quantum TLS key exchange on
# Configuration check: this machine (Post-quantum). Proves: TLS connections from this machine can use a hybrid ML-KEM key exchange.
# Chaos Monkey test from HeatMap 360. It only reads and asks: it never changes this machine or any other.
# Exit 0 = PASS (proved hardened). Exit 1 = FAIL or COULD NOT TEST. The first line of output is the verdict.
# Built from chaos/tests/Q7.ps1 and chaos/lib.ps1 in r360 by tools/build-chaos.mjs.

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

$script:ChaosId = 'Q7'
try {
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
} catch {
    Write-Verdict -Verdict 'COULD NOT TEST' -Summary "the test stopped: $($_.Exception.Message)"
}
