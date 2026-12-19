#Requires -Version 7.2
<#
.SYNOPSIS
    Creates one approved distribution list or mail-enabled security group in Exchange Online, as the approver.
.DESCRIPTION
    Run only by r360 (server/exchange-groups.mjs) inside its container. It reads one group spec as JSON on stdin; r360 has
    already validated it with public/widgets/group-builder.js. The approver's delegated Exchange.Manage token arrives in
    the environment variable R360_EXO_TOKEN and is removed from the environment at once. Every value is passed to the
    cmdlet as a parameter (splatting): nothing from the spec becomes code. Writes one JSON line: { ok, id, mail } or
    { ok: false, error }.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$connected = $false
try {
    $spec = [Console]::In.ReadToEnd() | ConvertFrom-Json
    if ($spec.kind -notin @('dl', 'mesg')) { throw 'Only distribution lists and mail-enabled security groups are made here.' }
    $token = $env:R360_EXO_TOKEN
    Remove-Item -Path Env:R360_EXO_TOKEN -ErrorAction SilentlyContinue
    if (-not $token) { throw 'No Exchange Online token was given.' }
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
    Connect-ExchangeOnline -AccessToken $token -UserPrincipalName $env:R360_EXO_UPN -ShowBanner:$false -ShowProgress:$false -SkipLoadingFormatData | Out-Null
    $connected = $true
    $params = @{
        Name                               = [string]$spec.name
        DisplayName                        = [string]$spec.name
        Alias                              = [string]$spec.nickname
        Type                               = $(if ($spec.kind -eq 'mesg') { 'Security' } else { 'Distribution' })
        ManagedBy                          = @($spec.owners | ForEach-Object { [string]$_ })
        MemberJoinRestriction              = 'Closed'
        MemberDepartRestriction            = 'Closed'
        RequireSenderAuthenticationEnabled = -not [bool]$spec.externalSenders
    }
    if (@($spec.members).Count -gt 0) { $params.Members = @($spec.members | ForEach-Object { [string]$_ }) }
    if ($spec.description) { $params.Notes = [string]$spec.description }
    $made = New-DistributionGroup @params
    $group = Get-DistributionGroup -Identity $made.Identity
    [pscustomobject]@{ ok = $true; id = [string]$group.ExternalDirectoryObjectId; mail = [string]$group.PrimarySmtpAddress } | ConvertTo-Json -Compress
}
catch {
    [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
finally {
    if ($connected) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
}
