# STT - Chaos - Q5 TLS 1.0 and 1.1 off on this machine
# Configuration check: this machine (Post-quantum). Proves: This machine can neither offer nor accept the old TLS versions.
# Chaos Monkey test from HeatMap 360. It only reads and asks: it never changes this machine or any other.
# Exit 0 = PASS (proved hardened). Exit 1 = FAIL or COULD NOT TEST. The first line of output is the verdict.
# Built from chaos/tests/Q5.ps1 and chaos/lib.ps1 in r360 by tools/build-chaos.mjs.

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

$script:ChaosId = 'Q5'
try {
    # Reads the SCHANNEL protocol keys. A value that is not set means the Windows default, which still allows TLS 1.0 and
    # 1.1 on Windows 11 24H2 and 25H2, so only an explicit Enabled = 0 passes.
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $notOff = @()
    foreach ($p in 'TLS 1.0', 'TLS 1.1') {
        foreach ($role in 'Client', 'Server') {
            $v = Get-RegValue -Path "$base\$p\$role" -Name 'Enabled'
            Add-Detail "$p $role Enabled = $(if ($null -eq $v) { 'not set (Windows default)' } else { $v })"
            if ($null -eq $v -or [int64]$v -ne 0) { $notOff += "$p $role" }
        }
    }
    if ($notOff.Count -gt 0) { Write-Verdict -Verdict 'FAIL' -Summary "not turned off: $($notOff -join ', ')." }
    Write-Verdict -Verdict 'PASS' -Summary 'TLS 1.0 and 1.1 are off for client and server.'
} catch {
    Write-Verdict -Verdict 'COULD NOT TEST' -Summary "the test stopped: $($_.Exception.Message)"
}
