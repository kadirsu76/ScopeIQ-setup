#Requires -Version 7.0
<#
.SYNOPSIS
  Idempotently registers the ScopeIQ Worker User-Assigned Managed Identity in
  Microsoft Purview Security & Compliance PowerShell (IPPS) and assigns it to
  a least-privilege read-only Role Group.

.DESCRIPTION
  Assigns ONLY read-only Purview roles:
    - Information Protection Reader
    - View-Only DLP Compliance Management

  In Azure public Cloud Shell, requests an IPPS token using the current Azure CLI
  session. Specify -Device to request device login explicitly.

  Requires Compliance Administrator or Global Administrator.

.EXAMPLE
  # Recommended in Azure Cloud Shell (resolves Managed Identity automatically):
  ./Setup-ScopeIqPurviewRbac.ps1 -ResourceGroupName rg-scopeiq-prod -IdentityName id-scopeiq-worker-prod

.EXAMPLE
  # Direct AppId (Client ID) + SpObjectId (Principal ID):
  ./Setup-ScopeIqPurviewRbac.ps1 -AppId <WORKER_CLIENT_ID> -SpObjectId <WORKER_PRINCIPAL_ID>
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

    [Parameter(Mandatory, ParameterSetName = 'ByIds')]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $AppId,

    [Parameter(Mandatory, ParameterSetName = 'ByIds')]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $SpObjectId,

    [string] $DisplayName = 'ScopeIQ Worker UAMI',
    [string] $RoleGroupName = 'scopeiq-purview-reader',
    [string[]] $Roles = @('Information Protection Reader', 'View-Only DLP Compliance Management'),
    [string] $UserPrincipalName = '',
    [switch] $Device
)

$ErrorActionPreference = 'Stop'
$guidRegex = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

if ($PSCmdlet.ParameterSetName -eq 'ByIdentity') {
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        throw "Azure CLI ('az') is required to resolve Managed Identity by name, or pass -AppId and -SpObjectId directly."
    }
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
    $AppId = [string]$identity.clientId
    $SpObjectId = [string]$identity.principalId
    if ($DisplayName -eq 'ScopeIQ Worker UAMI') {
        $DisplayName = "ScopeIQ Worker UAMI ($IdentityName)"
    }
    if ($AppId -notmatch $guidRegex -or $SpObjectId -notmatch $guidRegex) {
        throw "Resolved Managed Identity IDs are invalid (AppId='$AppId', SpObjectId='$SpObjectId')."
    }
    Write-Host "    AppId (ClientId)       : $AppId"
    Write-Host "    SpObjectId (Principal) : $SpObjectId"
}

$installed = Get-Module -ListAvailable -Name ExchangeOnlineManagement |
    Where-Object { $_.Version -ge [version]'3.8.0' } |
    Select-Object -First 1

if (-not $installed) {
    Write-Host "==> Installing ExchangeOnlineManagement module (CurrentUser)..." -ForegroundColor Cyan
    Install-Module -Name ExchangeOnlineManagement -MinimumVersion 3.8.0 -Scope CurrentUser -Force -AllowClobber
}

$connected = $false

try {
    Import-Module ExchangeOnlineManagement -MinimumVersion 3.8.0 -ErrorAction Stop

    $ippsCmd = Get-Command Connect-IPPSSession -ErrorAction Stop
    if ($ippsCmd.Module) {
        # Work around upstream ExchangeOnlineManagement bug in Azure Cloud Shell where
        # Connect-IPPSSession omits initializing $LogLevelValue before calling Connect-ExchangeOnline.
        & $ippsCmd.Module {
            $logLevelType = 'Microsoft.Online.CSE.RestApiPowerShellModule.Instrumentation.LogLevel' -as [type]
            if ($logLevelType) {
                $script:LogLevelValue = [enum]::Parse($logLevelType, 'Default')
            }
            else {
                $script:LogLevelValue = 'Default'
            }
        }
    }
    $ippsParams = $ippsCmd.Parameters
    $isCloudShell = -not [string]::IsNullOrWhiteSpace($env:ACC_CLOUD)

    $connectParams = @{ ShowBanner = $false }
    if ($ippsParams.ContainsKey('LogLevel')) {
        $connectParams.LogLevel = 'Default'
    }
    if ($Device) {
        if (-not $ippsParams.ContainsKey('Device')) {
            throw 'This version of Connect-IPPSSession does not support -Device.'
        }
        $connectParams.Device = $true
        Write-Host "==> Connecting to Security & Compliance PowerShell (IPPS) via Device Login..." -ForegroundColor Cyan
        Write-Host "    Open https://microsoft.com/devicelogin and enter the code shown below." -ForegroundColor Yellow
    }
    elseif ($isCloudShell) {
        $accountArgs = @()
        if ($SubscriptionId) { $accountArgs = @('--subscription', $SubscriptionId) }
        if (-not $UserPrincipalName) {
            $UserPrincipalName = & az account show @accountArgs --query user.name -o tsv
            if ($LASTEXITCODE -ne 0 -or -not $UserPrincipalName) {
                throw 'Could not identify the signed-in Cloud Shell user.'
            }
        }
        $connectParams.AccessToken = & az account get-access-token @accountArgs --resource 'https://ps.compliance.protection.outlook.com' --query accessToken -o tsv
        if ($LASTEXITCODE -ne 0 -or -not $connectParams.AccessToken) {
            throw 'Cloud Shell could not obtain an IPPS token silently. Check the Azure CLI error above.'
        }
        Write-Host '==> Connecting to IPPS using the current Cloud Shell session...' -ForegroundColor Cyan
    }
    else {
        Write-Host "==> Connecting to Security & Compliance PowerShell (IPPS)..." -ForegroundColor Cyan
    }
    if (-not [string]::IsNullOrWhiteSpace($UserPrincipalName) -and $ippsParams.ContainsKey('UserPrincipalName')) {
        $connectParams.UserPrincipalName = $UserPrincipalName
    }

    Connect-IPPSSession @connectParams | Out-Null
    $connected = $true

    # 1. Ensure Service Principal is registered in Security & Compliance
    $registered = @(Get-ServicePrincipal | Where-Object { $_.AppId -eq $AppId })
    $spCreated = $false
    if ($registered.Count -eq 0) {
        $parsedOid = [guid]::Empty
        if (-not [guid]::TryParse($SpObjectId, [ref]$parsedOid) -or $parsedOid -eq [guid]::Empty) {
            throw 'SpObjectId must be a valid Enterprise Application (Service Principal) Object ID GUID.'
        }
        Write-Host "==> Registering Service Principal in Security & Compliance..." -ForegroundColor Yellow
        New-ServicePrincipal -AppId $AppId -ObjectId $SpObjectId -DisplayName $DisplayName -ErrorAction Stop | Out-Null
        $spCreated = $true
        $registered = @(Get-ServicePrincipal | Where-Object { $_.AppId -eq $AppId })
    }
    if ($registered.Count -ne 1) {
        throw "Expected exactly one S&C service principal for AppId $AppId, found $($registered.Count)."
    }
    $scSp = $registered[0]

    # 2. Ensure read-only Purview Role Group exists
    $group = @(Get-RoleGroup | Where-Object { $_.Name -eq $RoleGroupName })
    $groupCreated = $false
    if ($group.Count -eq 0) {
        Write-Host "==> Creating read-only Role Group '$RoleGroupName'..." -ForegroundColor Yellow
        New-RoleGroup -Name $RoleGroupName -DisplayName $RoleGroupName -Roles $Roles -ErrorAction Stop | Out-Null
        $groupCreated = $true
        $group = @(Get-RoleGroup | Where-Object { $_.Name -eq $RoleGroupName })
    }
    elseif ([string]::IsNullOrWhiteSpace($group[0].DisplayName)) {
        Set-RoleGroup -Identity $RoleGroupName -DisplayName $RoleGroupName -ErrorAction Stop
    }

    # 3. Ensure SP is a member of the Role Group
    $knownIds = @(
        $SpObjectId,
        [string]$scSp.Identity,
        [string]$scSp.Id,
        [string]$scSp.ObjectId,
        [string]$scSp.Name,
        [string]$scSp.DisplayName
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

    $members = @(Get-RoleGroupMember -Identity $RoleGroupName -ResultSize Unlimited -ErrorAction Stop)
    $present = @($members | Where-Object {
        [string]$_.Identity -in $knownIds -or
        [string]$_.Id -in $knownIds -or
        [string]$_.ExternalDirectoryObjectId -in $knownIds -or
        [string]$_.Name -in $knownIds
    })

    $memberAdded = $false
    if ($present.Count -eq 0) {
        Write-Host "==> Adding Worker Managed Identity to '$RoleGroupName'..." -ForegroundColor Yellow
        Add-RoleGroupMember -Identity $RoleGroupName -Member $scSp.Identity -ErrorAction Stop
        $memberAdded = $true
        $members = @(Get-RoleGroupMember -Identity $RoleGroupName -ResultSize Unlimited -ErrorAction Stop)
        $present = @($members | Where-Object {
            [string]$_.Identity -in $knownIds -or
            [string]$_.Id -in $knownIds -or
            [string]$_.ExternalDirectoryObjectId -in $knownIds -or
            [string]$_.Name -in $knownIds
        })
    }

    if ($present.Count -eq 0) {
        throw "Membership write completed but could not be verified in Role Group '$RoleGroupName'."
    }

    Write-Host "`n==> Purview RBAC configured & verified!" -ForegroundColor Green
    [pscustomobject]@{
        Success            = $true
        AppId              = $AppId
        SpObjectId         = $SpObjectId
        SpDisplayName      = $scSp.DisplayName
        SpCreatedInSC      = $spCreated
        RoleGroup          = $RoleGroupName
        RoleGroupCreated   = $groupCreated
        RoleGroupRoles     = @($group[0].Roles | ForEach-Object { $_.ToString() })
        MemberAdded        = $memberAdded
        MembershipVerified = $true
    } | ConvertTo-Json -Depth 5
}
finally {
    if ($connected) {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
}
