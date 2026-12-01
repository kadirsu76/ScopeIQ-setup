#Requires -Version 7.0
<#
.SYNOPSIS
  Idempotently grants strictly read-only M365 Application Permissions to the
  ScopeIQ Worker User-Assigned Managed Identity (Microsoft Graph, Defender XDR,
  and Exchange Online for Purview IPPS).

.DESCRIPTION
  Works natively in Azure Cloud Shell (PowerShell), macOS, Linux, and Windows
  using the Azure CLI (`az`). No Microsoft.Graph PowerShell module install needed.

  Requires Entra ID Global Administrator or Privileged Role Administrator.

  Least-privilege safety rail:
  - Uses DeviceLocalCredential.ReadBasic.All (LAPS metadata only).
  - Explicitly refuses DeviceLocalCredential.Read.All (password-reading role).

.EXAMPLE
  # Recommended in Azure Cloud Shell (resolves Managed Identity automatically):
  ./Grant-ScopeIqM365Permissions.ps1 -ResourceGroupName rg-scopeiq-prod -IdentityName id-scopeiq-worker-prod

.EXAMPLE
  # Explicit Subscription + Managed Identity:
  ./Grant-ScopeIqM365Permissions.ps1 -SubscriptionId <SUB_ID> -ResourceGroupName rg-scopeiq-prod -IdentityName id-scopeiq-worker-prod

.EXAMPLE
  # Direct Principal Object ID (from Managed Identity Overview):
  ./Grant-ScopeIqM365Permissions.ps1 -WorkerPrincipalId <WORKER_UAMI_PRINCIPAL_ID>
#>
[CmdletBinding(DefaultParameterSetName = 'ByIdentity')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByIdentity')]
    [ValidateNotNullOrEmpty()]
    [string] $ResourceGroupName,

    [Parameter(Mandatory, ParameterSetName = 'ByIdentity')]
    [ValidateNotNullOrEmpty()]
    [string] $IdentityName,

    [Parameter(ParameterSetName = 'ByIdentity')]
    [string] $SubscriptionId = '',

    [Parameter(Mandatory, ParameterSetName = 'ByPrincipalId')]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $WorkerPrincipalId,

    [switch] $SkipPurviewExchangePermission
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw "Azure CLI ('az') is required. Run inside Azure Cloud Shell (PowerShell) or install Azure CLI."
}

$guidRegex = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$workerClientId = $null

if ($PSCmdlet.ParameterSetName -eq 'ByIdentity') {
    $idArgs = @('identity', 'show', '-g', $ResourceGroupName, '-n', $IdentityName, '-o', 'json')
    if (-not [string]::IsNullOrWhiteSpace($SubscriptionId)) {
        $idArgs += @('--subscription', $SubscriptionId)
    }
    Write-Host "==> Resolving Managed Identity '$IdentityName' in '$ResourceGroupName'..." -ForegroundColor Cyan
    $idJson = (& az @idArgs) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($idJson)) {
        throw "Failed to resolve Managed Identity '$IdentityName' in resource group '$ResourceGroupName'."
    }
    $identity = $idJson | ConvertFrom-Json
    $WorkerPrincipalId = [string]$identity.principalId
    $workerClientId = [string]$identity.clientId
    if ($WorkerPrincipalId -notmatch $guidRegex) {
        throw "Resolved principalId '$WorkerPrincipalId' is not a valid GUID."
    }
    Write-Host "    PrincipalId : $WorkerPrincipalId"
    Write-Host "    ClientId    : $workerClientId"
}

$GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000'
$MDE_APP_ID   = 'fc780465-2017-40d4-a0c5-307022471b92'
$EXO_APP_ID   = '00000002-0000-0ff1-ce00-000000000000'

function Grant-AppRoles {
    param(
        [Parameter(Mandatory)][string] $ResourceAppId,
        [Parameter(Mandatory)][string] $ResourceLabel,
        [Parameter(Mandatory)][string[]] $RoleNames
    )

    Write-Host "`n==> Resolving Service Principal for $ResourceLabel ($ResourceAppId)..." -ForegroundColor Cyan
    $spJson = (& az ad sp show --id $ResourceAppId -o json) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($spJson)) {
        throw "Could not find Service Principal for $ResourceLabel ($ResourceAppId) in this tenant."
    }
    $resourceSp = $spJson | ConvertFrom-Json
    $resourceSpId = [string]$resourceSp.id

    $existingJson = (& az rest --method GET `
        --url "https://graph.microsoft.com/v1.0/servicePrincipals/$WorkerPrincipalId/appRoleAssignments" `
        -o json) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to read existing appRoleAssignments for principal '$WorkerPrincipalId'. Ensure you have Global Admin or Privileged Role Admin."
    }
    $existingAssignments = @()
    if (-not [string]::IsNullOrWhiteSpace($existingJson)) {
        $parsed = $existingJson | ConvertFrom-Json
        $existingAssignments = @($parsed.value | Where-Object { $_.resourceId -eq $resourceSpId } | ForEach-Object { [string]$_.appRoleId })
    }

    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($roleName in $RoleNames) {
        # Safety rail: explicitly refuse password-reading LAPS permission
        if ($roleName -eq 'DeviceLocalCredential.Read.All') {
            throw "REFUSED: DeviceLocalCredential.Read.All reads LAPS passwords. Use DeviceLocalCredential.ReadBasic.All."
        }

        $matchedRole = @($resourceSp.appRoles | Where-Object {
            $_.value -eq $roleName -and $_.allowedMemberTypes -contains 'Application'
        }) | Select-Object -First 1

        if ($null -eq $matchedRole) {
            Write-Warning "  [WARN] App role '$roleName' not found on $ResourceLabel; skipping."
            $results.Add([pscustomobject]@{ Resource = $ResourceLabel; Role = $roleName; Status = 'NotFound' })
            continue
        }

        $roleId = [string]$matchedRole.id
        if ($existingAssignments -contains $roleId) {
            Write-Host "  [OK]   Already assigned: $roleName" -ForegroundColor DarkGray
            $results.Add([pscustomobject]@{ Resource = $ResourceLabel; Role = $roleName; Status = 'AlreadyAssigned' })
            continue
        }

        Write-Host "  [ADD]  Assigning $roleName ($roleId)..." -ForegroundColor Yellow
        $tmpBody = [System.IO.Path]::GetTempFileName()
        try {
            $payload = @{
                principalId = $WorkerPrincipalId
                resourceId  = $resourceSpId
                appRoleId   = $roleId
            } | ConvertTo-Json -Compress
            [System.IO.File]::WriteAllText($tmpBody, $payload, [System.Text.UTF8Encoding]::new($false))

            & az rest --method POST `
                --url "https://graph.microsoft.com/v1.0/servicePrincipals/$WorkerPrincipalId/appRoleAssignments" `
                --headers "Content-Type=application/json" `
                --body "@$tmpBody" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to assign role '$roleName' on $ResourceLabel."
            }
        }
        finally {
            Remove-Item -LiteralPath $tmpBody -Force -ErrorAction SilentlyContinue
        }

        Write-Host "  [DONE] Assigned $roleName" -ForegroundColor Green
        $results.Add([pscustomobject]@{ Resource = $ResourceLabel; Role = $roleName; Status = 'Assigned' })
    }

    return $results
}

$summary = [System.Collections.Generic.List[object]]::new()

$graphRoles = @(
    'DeviceManagementManagedDevices.Read.All'
    'DeviceLocalCredential.ReadBasic.All'
    'SecurityEvents.Read.All'
    'SecurityAlert.Read.All'
    'SecurityIncident.Read.All'
    'ThreatHunting.Read.All'
    'InformationProtectionPolicy.Read.All'
    'WindowsUpdates.Read.All'
)

foreach ($r in (Grant-AppRoles -ResourceAppId $GRAPH_APP_ID -ResourceLabel 'Microsoft Graph' -RoleNames $graphRoles)) {
    $summary.Add($r)
}

$mdeRoles = @(
    'Machine.Read.All'
    'Score.Read.All'
)
foreach ($r in (Grant-AppRoles -ResourceAppId $MDE_APP_ID -ResourceLabel 'WindowsDefenderATP' -RoleNames $mdeRoles)) {
    $summary.Add($r)
}

if (-not $SkipPurviewExchangePermission) {
    foreach ($r in (Grant-AppRoles -ResourceAppId $EXO_APP_ID -ResourceLabel 'Office 365 Exchange Online' -RoleNames @('Exchange.ManageAsApp'))) {
        $summary.Add($r)
    }
}

Write-Host "`n==> Completed! Summary:" -ForegroundColor Green
$summary | Format-Table -AutoSize

if (-not $SkipPurviewExchangePermission) {
    Write-Host "Next (if Purview IPPS is enabled): run ./Setup-ScopeIqPurviewRbac.ps1" -ForegroundColor Cyan
    if ($PSCmdlet.ParameterSetName -eq 'ByIdentity') {
        $subPart = if (-not [string]::IsNullOrWhiteSpace($SubscriptionId)) { " -SubscriptionId $SubscriptionId" } else { '' }
        Write-Host "  ./Setup-ScopeIqPurviewRbac.ps1 -ResourceGroupName $ResourceGroupName -IdentityName $IdentityName$subPart"
    }
    elseif ($workerClientId) {
        Write-Host "  ./Setup-ScopeIqPurviewRbac.ps1 -AppId $workerClientId -SpObjectId $WorkerPrincipalId"
    }
}
