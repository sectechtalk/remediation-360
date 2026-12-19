#Requires -Version 7.4
<#
.SYNOPSIS
    Turns on Group requests: Entity 360's Create a group page files them in r360, and r360 creates approved groups with
    the approver's own sign-in.
.DESCRIPTION
    Dry run by default: every step reports what exists and what it would change. Nothing is written without -Apply.
    Steps:
      1. Entra, r360-web: the Application ID URI api://<r360-web app id> if missing, and the delegated scope GroupRequests.Create under Expose an API (next to Tickets.Create).
      2. Entra, Entity 360 (-E360ClientId): the permission r360-web / GroupRequests.Create with admin consent, so any
         signed-in person can ask for a group without a prompt or an admin role.
      3. Entity 360's .env (-E360EnvFile): R360_GROUPS_SCOPE, and R360_URL=http://localhost:3660 if it is missing.
      4. Entra, r360-write: the delegated permissions r360 creates groups with, added to its tenant-wide consent:
         Microsoft Graph  User.Read.All, Group.ReadWrite.All, RoleManagement.ReadWrite.Directory,
                          PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup, PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup,
                          RoleManagementPolicy.ReadWrite.AzureADGroup, Team.Create
         Exchange Online  Exchange.Manage (distribution lists and mail-enabled security groups)
         Delegated only: Entra and Exchange still check the approver's own role on every call.
      5. Only with -LockSelfService: users can no longer create security groups or Microsoft 365 groups themselves
         (authorizationPolicy allowedToCreateSecurityGroups = false; Group.Unified setting EnableGroupCreation = false),
         so new groups come through Group requests. Admins can still create groups; Entity 360 lists those as
         "Groups created outside r360".
      6. Only with -RepairPermissionList: rebuilds the API permissions list of Entity 360 and r360-write from what is
         actually consented (their tenant-wide delegated grants and their application role assignments), keeping every
         entry already listed. Versions of this script before 2026-12-13 replaced those lists with only the permissions
         this script adds; consent was never touched, so sign-ins kept working, but the portal's API permissions page
         showed too little. Adds only; never removes a permission or a consent.
    Free; rerunning is safe. Run as a Global Administrator or Privileged Role Administrator.
    Undo: remove the permissions from the two app registrations and the .env line; for step 5 set both settings back.
.EXAMPLE
    pwsh -File .\tools\Set-R360GroupRequests.ps1
.EXAMPLE
    pwsh -File .\tools\Set-R360GroupRequests.ps1 -Apply
.EXAMPLE
    pwsh -File .\tools\Set-R360GroupRequests.ps1 -LockSelfService -Apply
.EXAMPLE
    pwsh -File .\tools\Set-R360GroupRequests.ps1 -RepairPermissionList -Apply
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9a-fA-F-]{36}$')][string]$E360ClientId = '00000000-0000-4000-8000-0000000000a3',
    [string]$E360EnvFile = 'C:\path\to\entity-360\.env',
    [switch]$LockSelfService,
    [switch]$RepairPermissionList,
    [switch]$Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'R360.Common.psm1') -Force
$cfg = Get-R360Config
$log = Enable-R360Log -Name 'Set-R360GroupRequests'
$scopeName = 'GroupRequests.Create'
$graphWanted = @('User.Read.All', 'Group.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup',
    'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.AzureADGroup', 'Team.Create')
$exoAppId = '00000002-0000-0ff1-ce00-000000000000'
$exoWanted = @('Exchange.Manage')
$unifiedTemplate = '62375ab9-6b52-47ed-826b-58e47e0e304b'
$report = [System.Collections.Generic.List[object]]::new()
$note = { param($stage, $check, $status, $detail) $report.Add([pscustomobject]@{ Stage = $stage; Check = $check; Status = $status; Detail = $detail }) }
$prop = { param($obj, $name) if ($null -ne $obj -and $obj.PSObject.Properties[$name]) { $obj.$name } }

# Adds delegated scopes of one API to an app registration and to its tenant-wide consent. Returns nothing.
function Add-DelegatedScope {
    param($App, [string]$ResourceAppId, [string[]]$Wanted, [string]$Label)
    $res = @(Invoke-R360Graph -Uri "/v1.0/servicePrincipals?`$filter=appId eq '$ResourceAppId'&`$select=id,appId,displayName,oauth2PermissionScopes" -All) | Select-Object -First 1
    if (-not $res) { throw "$Label has no service principal in this tenant." }
    $ids = @{}
    foreach ($n in $Wanted) {
        $s = $res.oauth2PermissionScopes | Where-Object value -EQ $n | Select-Object -First 1
        if (-not $s) { throw "Delegated scope $n not found on $Label." }
        $ids[$n] = $s.id
    }
    $rra = @(& $prop $App 'requiredResourceAccess' | ForEach-Object { @{ resourceAppId = $_.resourceAppId; resourceAccess = @($_.resourceAccess | ForEach-Object { @{ id = $_.id; type = $_.type } }) } })
    $entry = $rra | Where-Object { $_.resourceAppId -eq $ResourceAppId } | Select-Object -First 1
    if (-not $entry) { $entry = @{ resourceAppId = $ResourceAppId; resourceAccess = @() }; $rra += $entry }
    $missing = @($Wanted | Where-Object { $ids[$_] -notin @($entry.resourceAccess | ForEach-Object { $_.id }) })
    if ($missing) {
        if ($Apply) {
            $entry.resourceAccess = @($entry.resourceAccess) + @($missing | ForEach-Object { @{ id = $ids[$_]; type = 'Scope' } })
            Invoke-R360Graph -Method PATCH -Uri "/v1.0/applications/$($App.id)" -Body @{ requiredResourceAccess = $rra } | Out-Null
            & $note 'Entra' "$($cfg.AppWrite) $Label permissions" 'ADDED' ($missing -join ', ')
        } else { & $note 'Entra' "$($cfg.AppWrite) $Label permissions" 'WOULD ADD' ($missing -join ', ') }
    } else { & $note 'Entra' "$($cfg.AppWrite) $Label permissions" 'OK' ($Wanted -join ', ') }
    $sp = @(Invoke-R360Graph -Uri "/v1.0/servicePrincipals?`$filter=appId eq '$($App.appId)'&`$select=id" -All) | Select-Object -First 1
    if (-not $sp) { throw "$($cfg.AppWrite) has no enterprise application (service principal) in this tenant." }
    $grant = @(Invoke-R360Graph -Uri "/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)'" -All | ForEach-Object { $_ } | Where-Object { $_.resourceId -eq $res.id -and $_.consentType -eq 'AllPrincipals' }) | Select-Object -First 1
    $have = @("$(& $prop $grant 'scope')" -split ' ' | Where-Object { $_ })
    $add = @($Wanted | Where-Object { $_ -notin $have })
    if (-not $add) { & $note 'Entra' "$($cfg.AppWrite) $Label consent" 'OK' 'already granted'; return }
    if (-not $Apply) { & $note 'Entra' "$($cfg.AppWrite) $Label consent" 'WOULD GRANT' ($add -join ', '); return }
    if ($grant) { Invoke-R360Graph -Method PATCH -Uri "/v1.0/oauth2PermissionGrants/$($grant.id)" -Body @{ scope = (@($have + $add) -join ' ') } | Out-Null }
    else { Invoke-R360Graph -Method POST -Uri '/v1.0/oauth2PermissionGrants' -Body @{ clientId = $sp.id; consentType = 'AllPrincipals'; resourceId = $res.id; scope = ($add -join ' ') } | Out-Null }
    & $note 'Entra' "$($cfg.AppWrite) $Label consent" 'GRANTED' ($add -join ', ')
}

# Lists in the app registration every permission the app really holds (tenant-wide delegated grants and application role
# assignments), adding to what is listed. Never removes anything and never changes consent.
function Repair-PermissionList {
    param([Parameter(Mandatory)][string]$AppFilter, [Parameter(Mandatory)][string]$Label)
    $app = @(Invoke-R360Graph -Uri "/v1.0/applications?`$filter=$AppFilter&`$select=id,appId,displayName,requiredResourceAccess" -All)
    if ($app.Count -ne 1) { throw "Expected exactly one app registration for $Label; found $($app.Count)." }
    $app = $app[0]
    $sp = @(Invoke-R360Graph -Uri "/v1.0/servicePrincipals?`$filter=appId eq '$($app.appId)'&`$select=id" -All) | Select-Object -First 1
    if (-not $sp) { throw "$Label has no enterprise application (service principal) in this tenant." }
    # resourceAppId -> list of @{ id; type }, starting from what is listed now.
    $want = [ordered]@{}
    foreach ($r in @(& $prop $app 'requiredResourceAccess')) {
        $want[$r.resourceAppId] = [System.Collections.Generic.List[object]]::new()
        foreach ($a in @(& $prop $r 'resourceAccess')) { $want[$r.resourceAppId].Add(@{ id = $a.id; type = $a.type }) }
    }
    $before = @($want.Values | ForEach-Object { $_ }).Count
    $resCache = @{}
    $resource = { param($spId) if (-not $resCache.ContainsKey($spId)) { $resCache[$spId] = Invoke-R360Graph -Uri "/v1.0/servicePrincipals/$spId`?`$select=id,appId,displayName,oauth2PermissionScopes,appRoles" }; $resCache[$spId] }
    $addTo = { param($resAppId, $id, $type)
        if (-not $want.Contains($resAppId)) { $want[$resAppId] = [System.Collections.Generic.List[object]]::new() }
        if (-not @($want[$resAppId] | Where-Object { $_.id -eq $id -and $_.type -eq $type })) { $want[$resAppId].Add(@{ id = $id; type = $type }) }
    }
    $unknown = [System.Collections.Generic.List[string]]::new()
    foreach ($g in @(Invoke-R360Graph -Uri "/v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)'" -All | Where-Object { $_.consentType -eq 'AllPrincipals' })) {
        $res = & $resource $g.resourceId
        foreach ($n in @("$(& $prop $g 'scope')" -split ' ' | Where-Object { $_ })) {
            $s = @(& $prop $res 'oauth2PermissionScopes') | Where-Object { $_.value -eq $n } | Select-Object -First 1
            if ($s) { & $addTo $res.appId $s.id 'Scope' } else { $unknown.Add("$($res.displayName) $n") }
        }
    }
    foreach ($ra in @(Invoke-R360Graph -Uri "/v1.0/servicePrincipals/$($sp.id)/appRoleAssignments" -All)) {
        $res = & $resource $ra.resourceId
        & $addTo $res.appId $ra.appRoleId 'Role'
    }
    $after = @($want.Values | ForEach-Object { $_ }).Count
    $added = $after - $before
    if ($unknown.Count) { & $note 'Entra' "$Label consented scopes not found" 'NOTE' ($unknown -join ', ') }
    if (-not $added) { & $note 'Entra' "$Label API permissions list" 'OK' "$before listed, matches consent"; return }
    if (-not $Apply) { & $note 'Entra' "$Label API permissions list" 'WOULD ADD' "$added (listed now $before, consented $after)"; return }
    $body = @($want.Keys | ForEach-Object { @{ resourceAppId = $_; resourceAccess = @($want[$_]) } })
    Invoke-R360Graph -Method PATCH -Uri "/v1.0/applications/$($app.id)" -Body @{ requiredResourceAccess = $body } | Out-Null
    & $note 'Entra' "$Label API permissions list" 'ADDED' "$added (now $after listed)"
}


try {
    Write-R360Step "Log: $log"
    Write-R360Step ($Apply ? 'APPLY: changes will be made' : 'DRY RUN: nothing will be changed (add -Apply)')
    $graphScopes = @('Application.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All')
    if ($LockSelfService) { $graphScopes += @('Policy.ReadWrite.Authorization', 'Directory.ReadWrite.All') }
    if (-not (Connect-R360Graph -Scopes $graphScopes)) { throw 'Graph sign-in failed.' }

    # --- 1. r360-web exposes GroupRequests.Create ---
    # If more than one app has the name, use the one that already exposes Tickets.Create (Set-R360E360Tickets.ps1).
    $webs = @(Invoke-R360Graph -Uri "/v1.0/applications?`$filter=displayName eq '$($cfg.AppWeb)'&`$select=id,appId,identifierUris,api" -All)
    if (-not $webs) { throw "$($cfg.AppWeb) was not found in Entra." }
    $web = @($webs | Where-Object { @(& $prop (& $prop $_ 'api') 'oauth2PermissionScopes' | ForEach-Object { $_.value }) -contains 'Tickets.Create' }) + $webs | Select-Object -First 1
    if ($webs.Count -gt 1) { & $note 'Entra' "$($cfg.AppWeb) app" 'NOTE' "$($webs.Count) apps have this name; using client ID $($web.appId)" }
    $uri = "api://$($web.appId)"
    $uris = @(& $prop $web 'identifierUris')
    if ($uris -notcontains $uri) {
        if ($Apply) { Invoke-R360Graph -Method PATCH -Uri "/v1.0/applications/$($web.id)" -Body @{ identifierUris = @($uris + $uri) } | Out-Null; & $note 'Entra' "$($cfg.AppWeb) Application ID URI" 'ADDED' $uri }
        else { & $note 'Entra' "$($cfg.AppWeb) Application ID URI" 'WOULD ADD' $uri }
    } else { & $note 'Entra' "$($cfg.AppWeb) Application ID URI" 'OK' $uri }
    # Send every existing scope back unchanged: Graph refuses the PATCH if an enabled scope is missing or differs.
    $apiRaw = (Invoke-MgGraphRequest -Method GET -Uri "/v1.0/applications/$($web.id)?`$select=api" -OutputType Json | ConvertFrom-Json -AsHashtable).api
    $scopes = @(if ($apiRaw -and $apiRaw.oauth2PermissionScopes) { $apiRaw.oauth2PermissionScopes })
    $scope = $scopes | Where-Object { $_.value -eq $scopeName } | Select-Object -First 1
    if (-not $scope) {
        $scope = [ordered]@{
            id = [guid]::NewGuid().ToString(); value = $scopeName; type = 'Admin'; isEnabled = $true
            adminConsentDisplayName = 'Ask r360 for a new group'
            adminConsentDescription = 'Lets a 360 app send a group request (the decision tree''s parameters) to r360 for approval, as the signed-in user. r360 creates the group only after a group approver approves it.'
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
            & $note 'Entra' 'Admin consent' 'GRANTED' "$($e3.displayName) -> $($cfg.AppWeb) $scopeName"
        } else { & $note 'Entra' 'Admin consent' 'WOULD GRANT' "$($e3.displayName) -> $($cfg.AppWeb) $scopeName" }
    } else { & $note 'Entra' 'Admin consent' 'OK' 'already granted' }

    # --- 3. Entity 360's .env ---
    $line = "R360_GROUPS_SCOPE=$uri/$scopeName"
    $urlLine = 'R360_URL=http://localhost:3660'
    if (-not (Test-Path -LiteralPath $E360EnvFile)) { & $note 'Entity 360' '.env' 'MISSING' "$E360EnvFile not found; add: $line and $urlLine" }
    else {
        $lines = @(Get-Content -LiteralPath $E360EnvFile)
        $hasUrl = [bool]($lines | Where-Object { $_ -match '^R360_URL=' })
        if ($lines -contains $line -and $hasUrl) { & $note 'Entity 360' 'R360_GROUPS_SCOPE' 'OK' "$uri/$scopeName" }
        elseif ($Apply) {
            $keep = @($lines | Where-Object { $_ -notmatch '^R360_GROUPS_SCOPE=' }) + $line
            if (-not $hasUrl) { $keep += $urlLine; & $note 'Entity 360' 'R360_URL' 'SET' 'http://localhost:3660' }
            Set-Content -LiteralPath $E360EnvFile -Value $keep -Encoding utf8; & $note 'Entity 360' 'R360_GROUPS_SCOPE' 'SET' "$uri/$scopeName"
        }
        else { & $note 'Entity 360' 'R360_GROUPS_SCOPE' 'WOULD SET' "$uri/$scopeName$(if (-not $hasUrl) { ' (and R360_URL=http://localhost:3660)' })" }
    }

    # --- 4. r360-write creates the groups as the approver ---
    $write = @(Invoke-R360Graph -Uri "/v1.0/applications?`$filter=displayName eq '$($cfg.AppWrite)'&`$select=id,appId,displayName,requiredResourceAccess" -All)
    if ($write.Count -ne 1) { throw "Expected exactly one app registration named $($cfg.AppWrite); found $($write.Count)." }
    Add-DelegatedScope -App $write[0] -ResourceAppId $cfg.GraphAppId -Wanted $graphWanted -Label 'Microsoft Graph'
    $write = @(Invoke-R360Graph -Uri "/v1.0/applications?`$filter=displayName eq '$($cfg.AppWrite)'&`$select=id,appId,displayName,requiredResourceAccess" -All)
    Add-DelegatedScope -App $write[0] -ResourceAppId $exoAppId -Wanted $exoWanted -Label 'Office 365 Exchange Online'

    # --- 5. Optional: no self-service group creation ---
    if ($LockSelfService) {
        $auth = Invoke-R360Graph -Uri '/v1.0/policies/authorizationPolicy'
        if ($auth.defaultUserRolePermissions.allowedToCreateSecurityGroups -eq $false) { & $note 'Entra' 'Users can create security groups' 'OK' 'No' }
        elseif ($Apply) { Invoke-R360Graph -Method PATCH -Uri '/v1.0/policies/authorizationPolicy' -Body @{ defaultUserRolePermissions = @{ allowedToCreateSecurityGroups = $false } } | Out-Null; & $note 'Entra' 'Users can create security groups' 'SET' 'No' }
        else { & $note 'Entra' 'Users can create security groups' 'WOULD SET' 'No' }
        $setting = @(Invoke-R360Graph -Uri '/v1.0/groupSettings' -All | Where-Object { (& $prop $_ 'templateId') -eq $unifiedTemplate }) | Select-Object -First 1
        $current = if ($setting) { ($setting.values | Where-Object name -EQ 'EnableGroupCreation').value } else { 'true (no setting)' }
        if ($current -eq 'false') { & $note 'Entra' 'Microsoft 365 group creation by users' 'OK' 'off' }
        elseif ($Apply) {
            if ($setting) {
                $values = @($setting.values | ForEach-Object { @{ name = $_.name; value = $(if ($_.name -eq 'EnableGroupCreation') { 'false' } else { $_.value }) } })
                Invoke-R360Graph -Method PATCH -Uri "/v1.0/groupSettings/$($setting.id)" -Body @{ values = $values } | Out-Null
            } else { Invoke-R360Graph -Method POST -Uri '/v1.0/groupSettings' -Body @{ templateId = $unifiedTemplate; values = @(@{ name = 'EnableGroupCreation'; value = 'false' }) } | Out-Null }
            & $note 'Entra' 'Microsoft 365 group creation by users' 'SET' 'off'
        } else { & $note 'Entra' 'Microsoft 365 group creation by users' 'WOULD SET' "off (now $current)" }
    }
    # --- 6. Optional: list every consented permission on the two app registrations again ---
    if ($RepairPermissionList) {
        Repair-PermissionList -AppFilter "appId eq '$E360ClientId'" -Label 'Entity 360'
        Repair-PermissionList -AppFilter "displayName eq '$($cfg.AppWrite)'" -Label $cfg.AppWrite
    }
    if ($Apply) {
        Write-R360Step 'Next: C:\path\to\scripts\Install-E360Local.ps1 -Update -Apply (copies the .env to the running Entity 360).'
        Write-R360Step 'Next: in r360, End write session, then Elevate to write again, then open Group requests.'
    }
}
finally {
    $report | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
    Disable-R360Log
}
