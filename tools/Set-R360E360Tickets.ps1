#Requires -Version 7.4
<#
.SYNOPSIS
    Lets a 360 app's Feature requests page (Entity 360 by default, or -AppName/-E360ClientId/-E360EnvFile for another,
    such as Exchange 360) file R360-CHG tickets in r360 with the signed-in person's own sign-in.
.DESCRIPTION
    Dry run by default: every step reports what exists and what it would change. Nothing is written without -Apply.
    Steps:
      1. Entra, r360-web: adds the Application ID URI api://<r360-web app id> if missing, and the delegated scope
         Tickets.Create under Expose an API.
      2. Entra, Entity 360 app registration (-E360ClientId, default 00000000-0000-4000-8000-0000000000a3): adds the
         delegated permission r360-web / Tickets.Create and grants admin consent for the tenant, so no one has to consent
         or elevate to file a ticket.
      3. The app's settings: writes R360_TICKETS_SCOPE, and R360_URL when it is missing or -R360Url is given, into
         -E360EnvFile (default C:\path\to\entity-360\.env, which Install-E360Local.ps1 copies to the running
         copy). An R360_URL already there is kept, so Exchange 360's http://host.docker.internal:3660 stays. Other lines are kept.
      4. Local r360 (only for an app other than Entity 360, which is built in): adds the app's client ID and -AppName to
         R360_TICKET_APPS in -R360EnvFile (default C:\ProgramData\r360-local\r360.env). Restart r360 afterwards with
         .\tools\Install-R360Local.ps1 -Update -Apply.
    Change requests must already be on in r360 (tools/Set-R360ChangeRequests.ps1). Free; rerunning is safe.
    Undo: remove Tickets.Create from Entity 360's API permissions and the two .env lines.
.EXAMPLE
    pwsh -File .\tools\Set-R360E360Tickets.ps1
.EXAMPLE
    pwsh -File .\tools\Set-R360E360Tickets.ps1 -Apply
.EXAMPLE
    pwsh -File .\tools\Set-R360E360Tickets.ps1 -AppName 'Exchange 360' -E360ClientId <its client ID> -E360EnvFile C:\path\to\ex360\.env -Apply
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9a-fA-F-]{36}$')][string]$E360ClientId = '00000000-0000-4000-8000-0000000000a3',
    [string]$E360EnvFile = 'C:\path\to\entity-360\.env',
    [string]$R360Url = 'http://localhost:3660',
    [ValidatePattern('^[\w .&-]{2,40}$')][string]$AppName = 'Entity 360',
    [string]$R360EnvFile = 'C:\ProgramData\r360-local\r360.env',
    [switch]$Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'R360.Common.psm1') -Force
$cfg = Get-R360Config
$log = Enable-R360Log -Name 'Set-R360E360Tickets'
$scopeName = 'Tickets.Create'
$report = [System.Collections.Generic.List[object]]::new()
$note = { param($stage, $check, $status, $detail) $report.Add([pscustomobject]@{ Stage = $stage; Check = $check; Status = $status; Detail = $detail }) }
$prop = { param($obj, $name) if ($null -ne $obj -and $obj.PSObject.Properties[$name]) { $obj.$name } }
try {
    Write-R360Step "Log: $log"
    Write-R360Step ($Apply ? 'APPLY: changes will be made' : 'DRY RUN: nothing will be changed (add -Apply)')
    if ($R360Url -notmatch '^https?://[A-Za-z0-9.-]+(:\d+)?$') { throw "R360Url must look like http://localhost:3660 (no path)." }

    # --- 1. r360-web exposes Tickets.Create ---
    if (-not (Connect-R360Graph -Scopes @('Application.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All'))) { throw 'Graph sign-in failed.' }
    $web = @(Invoke-R360Graph -Uri "/v1.0/applications?`$filter=displayName eq '$($cfg.AppWeb)'&`$select=id,appId,identifierUris,api" -All) | Select-Object -First 1
    if (-not $web) { throw "$($cfg.AppWeb) was not found in Entra." }
    $uri = "api://$($web.appId)"
    $uris = @(& $prop $web 'identifierUris')
    if ($uris -notcontains $uri) {
        if ($Apply) { Invoke-R360Graph -Method PATCH -Uri "/v1.0/applications/$($web.id)" -Body @{ identifierUris = @($uris + $uri) } | Out-Null; & $note 'Entra' "$($cfg.AppWeb) Application ID URI" 'ADDED' $uri }
        else { & $note 'Entra' "$($cfg.AppWeb) Application ID URI" 'WOULD ADD' $uri }
    } else { & $note 'Entra' "$($cfg.AppWeb) Application ID URI" 'OK' $uri }
    # Read the scopes as raw JSON and send every existing one back unchanged: Graph refuses the PATCH
    # (CannotDeleteOrUpdateEnabledEntitlement) if an enabled scope is missing or differs in any field.
    $apiRaw = (Invoke-MgGraphRequest -Method GET -Uri "/v1.0/applications/$($web.id)?`$select=api" -OutputType Json | ConvertFrom-Json -AsHashtable).api
    $scopes = @(if ($apiRaw -and $apiRaw.oauth2PermissionScopes) { $apiRaw.oauth2PermissionScopes })
    & $note 'Entra' "$($cfg.AppWeb) existing scopes" 'INFO' (($scopes | ForEach-Object { $_.value }) -join ', ')
    $scope = $scopes | Where-Object { $_.value -eq $scopeName } | Select-Object -First 1
    if (-not $scope) {
        $scope = [ordered]@{
            id = [guid]::NewGuid().ToString(); value = $scopeName; type = 'Admin'; isEnabled = $true
            adminConsentDisplayName = 'File r360 tickets from the 360 apps'
            adminConsentDescription = 'Lets a 360 app file feature requests and bug reports as R360-CHG change requests in r360, as the signed-in user.'
            userConsentDisplayName = $null; userConsentDescription = $null
        }
        if ($Apply) {
            Invoke-R360Graph -Method PATCH -Uri "/v1.0/applications/$($web.id)" -Body @{ api = @{ oauth2PermissionScopes = @($scopes + $scope) } } | Out-Null
            & $note 'Entra' "$($cfg.AppWeb) scope $scopeName" 'ADDED' 'delegated'
        } else { & $note 'Entra' "$($cfg.AppWeb) scope $scopeName" 'WOULD ADD' 'delegated' }
    } else { & $note 'Entra' "$($cfg.AppWeb) scope $scopeName" 'OK' "id $($scope.id)" }

    # --- 2. Entity 360 has the permission, with admin consent ---
    $e3 = @(Invoke-R360Graph -Uri "/v1.0/applications?`$filter=appId eq '$E360ClientId'&`$select=id,appId,displayName,requiredResourceAccess" -All) | Select-Object -First 1
    if (-not $e3) { throw "No app registration has the client ID $E360ClientId." }
    Write-R360Step "$AppName app registration: $($e3.displayName)"
    $rra = @(& $prop $e3 'requiredResourceAccess')
    $forWeb = $rra | Where-Object resourceAppId -EQ $web.appId | Select-Object -First 1
    $hasPerm = $forWeb -and @(& $prop $forWeb 'resourceAccess' | Where-Object { $_.id -eq $scope.id }).Count
    if (-not $hasPerm) {
        if ($Apply) {
            $others = @($rra | Where-Object resourceAppId -NE $web.appId)
            $access = @(& $prop $forWeb 'resourceAccess') + @{ id = $scope.id; type = 'Scope' }
            Invoke-R360Graph -Method PATCH -Uri "/v1.0/applications/$($e3.id)" -Body @{ requiredResourceAccess = @($others + @{ resourceAppId = $web.appId; resourceAccess = $access }) } | Out-Null
            & $note 'Entra' "$($e3.displayName) permission" 'ADDED' "$($cfg.AppWeb) / $scopeName"
        } else { & $note 'Entra' "$($e3.displayName) permission" 'WOULD ADD' "$($cfg.AppWeb) / $scopeName" }
    } else { & $note 'Entra' "$($e3.displayName) permission" 'OK' "$($cfg.AppWeb) / $scopeName" }
    $e3Sp = @(Invoke-R360Graph -Uri "/v1.0/servicePrincipals?`$filter=appId eq '$E360ClientId'&`$select=id" -All) | Select-Object -First 1
    $webSp = @(Invoke-R360Graph -Uri "/v1.0/servicePrincipals?`$filter=appId eq '$($web.appId)'&`$select=id" -All) | Select-Object -First 1
    if (-not $e3Sp -or -not $webSp) { throw 'A service principal is missing (sign in to each app once, or create it in Enterprise applications).' }
    $grant = @(Invoke-R360Graph -Uri "/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($e3Sp.id)'" -All | ForEach-Object { $_ } | Where-Object { $_.resourceId -eq $webSp.id -and $_.consentType -eq 'AllPrincipals' }) | Select-Object -First 1
    $have = @("$(& $prop $grant 'scope')" -split ' ' | Where-Object { $_ })
    if ($have -notcontains $scopeName) {
        if ($Apply) {
            if ($grant) { Invoke-R360Graph -Method PATCH -Uri "/v1.0/oauth2PermissionGrants/$($grant.id)" -Body @{ scope = (@($have + $scopeName) -join ' ') } | Out-Null }
            else { Invoke-R360Graph -Method POST -Uri '/v1.0/oauth2PermissionGrants' -Body @{ clientId = $e3Sp.id; consentType = 'AllPrincipals'; resourceId = $webSp.id; scope = $scopeName } | Out-Null }
            & $note 'Entra' 'Admin consent' 'GRANTED' "$($e3.displayName) -> $($cfg.AppWeb) $scopeName (every user, no prompt)"
        } else { & $note 'Entra' 'Admin consent' 'WOULD GRANT' "$($e3.displayName) -> $($cfg.AppWeb) $scopeName (tenant-wide)" }
    } else { & $note 'Entra' 'Admin consent' 'OK' 'already granted' }

    # --- 3. The app's .env ---
    $want = [ordered]@{ R360_URL = $R360Url; R360_TICKETS_SCOPE = "$uri/$scopeName" }
    if (-not (Test-Path $E360EnvFile)) { & $note $AppName '.env' 'MISSING' "$E360EnvFile not found; add: $(($want.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '  ')" }
    else {
        $lines = @(Get-Content -LiteralPath $E360EnvFile)
        foreach ($k in $want.Keys) {
            $cur = $lines | Where-Object { $_ -match "^$k=" } | Select-Object -First 1
            if ($cur -eq "$k=$($want[$k])") { & $note $AppName $k 'OK' $want[$k]; continue }
            # Keep an R360_URL that is already set (Exchange 360 in Docker reaches r360 at host.docker.internal) unless -R360Url was given.
            if ($k -eq 'R360_URL' -and $cur -and -not $PSBoundParameters.ContainsKey('R360Url')) { & $note $AppName $k 'KEPT' ($cur -replace '^R360_URL=', ''); continue }
            if ($Apply) {
                $lines = @($lines | Where-Object { $_ -notmatch "^$k=" }) + "$k=$($want[$k])"
                & $note $AppName $k 'SET' $want[$k]
            } else { & $note $AppName $k 'WOULD SET' $want[$k] }
        }
        if ($Apply) { Set-Content -LiteralPath $E360EnvFile -Value $lines -Encoding utf8 }
    }

    # --- 4. Local r360 accepts tickets from this app (Entity 360 is built in) ---
    $restartR360 = $false
    if ($E360ClientId -ne '00000000-0000-4000-8000-0000000000a3') {
        if (-not (Test-Path -LiteralPath $R360EnvFile)) { & $note 'r360' 'R360_TICKET_APPS' 'MISSING' "$R360EnvFile not found; add R360_TICKET_APPS={""$($E360ClientId.ToLower())"":""$AppName""}" }
        else {
            $rLines = @(Get-Content -LiteralPath $R360EnvFile)
            $cur = $rLines | Where-Object { $_ -match '^R360_TICKET_APPS=' } | Select-Object -First 1
            $apps = [ordered]@{}
            if ($cur) { ($cur -replace '^R360_TICKET_APPS=', '' | ConvertFrom-Json -AsHashtable).GetEnumerator() | ForEach-Object { $apps[$_.Key.ToLower()] = $_.Value } }
            if ($apps[$E360ClientId.ToLower()] -eq $AppName) { & $note 'r360' 'R360_TICKET_APPS' 'OK' "$AppName ($E360ClientId)" }
            elseif ($Apply) {
                $apps[$E360ClientId.ToLower()] = $AppName
                $rLines = @($rLines | Where-Object { $_ -notmatch '^R360_TICKET_APPS=' }) + "R360_TICKET_APPS=$($apps | ConvertTo-Json -Compress)"
                Set-Content -LiteralPath $R360EnvFile -Value $rLines -Encoding utf8NoBOM
                & $note 'r360' 'R360_TICKET_APPS' 'SET' "$AppName ($E360ClientId)"; $restartR360 = $true
            } else { & $note 'r360' 'R360_TICKET_APPS' 'WOULD SET' "$AppName ($E360ClientId)" }
        }
    }
    if ($Apply -and $restartR360) { Write-R360Step 'Next: pwsh -File .\tools\Install-R360Local.ps1 -Update -Apply (restarts r360 with the new R360_TICKET_APPS).' }
    if ($Apply -and $AppName -eq 'Entity 360') { Write-R360Step 'Next: C:\path\to\scripts\Install-E360Local.ps1 -Update -Apply (copies the .env to the running copy).' }
    elseif ($Apply) { Write-R360Step "Next: restart $AppName so it reads the new .env." }
}
finally {
    $report | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
    Disable-R360Log
}
