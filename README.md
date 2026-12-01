# ScopeIQ Setup Scripts (Read-Only M365 & Purview RBAC)

Public companion repository containing **only** the two idempotent PowerShell 7 (`.ps1`) scripts required to grant **least-privilege, strictly read-only** Microsoft 365 permissions to the ScopeIQ Worker User-Assigned Managed Identity (`id-scopeiq-worker-<env>`).

- **Zero secrets, zero tenant IDs, zero application source code.**
- Designed to run directly inside **Azure Cloud Shell (PowerShell)** without authenticating to any private repository.
- Explicitly enforces `DeviceLocalCredential.ReadBasic.All` (LAPS backup metadata only — never reads LAPS passwords).

---

## Quick Start in Azure Cloud Shell (PowerShell)

Open **Azure Portal → Cloud Shell → PowerShell** and clone this repository:

```powershell
git clone https://github.com/kadirsu76/ScopeIQ-setup.git
cd ScopeIQ-setup
```

### 1. Grant Microsoft Graph, Defender XDR & Exchange App Roles
*(Requires Entra ID **Global Administrator** or **Privileged Role Administrator**)*

```powershell
./Grant-ScopeIqM365Permissions.ps1 `
  -SubscriptionId "<SUBSCRIPTION_ID>" `
  -ResourceGroupName "<RESOURCE_GROUP>" `
  -IdentityName "id-scopeiq-worker-<env>"
```

*(Purview kullanılmıyorsa `-SkipPurviewExchangePermission` parametresini ekleyebilirsiniz.)*

### 2. Grant Microsoft Purview IPPS Read-Only RBAC *(Optional — if Purview is enabled)*
*(Requires **Compliance Administrator** or **Global Administrator**; Azure Cloud Shell automatically uses Device Login)*

```powershell
./Setup-ScopeIqPurviewRbac.ps1 `
  -SubscriptionId "<SUBSCRIPTION_ID>" `
  -ResourceGroupName "<RESOURCE_GROUP>" `
  -IdentityName "id-scopeiq-worker-<env>"
```

---

## Exact Permissions Granted (Audit Reference)

### `Grant-ScopeIqM365Permissions.ps1`

| API / Resource | Application Role | Purpose |
|---|---|---|
| **Microsoft Graph** | `DeviceManagementManagedDevices.Read.All` | Intune managed devices & discovered apps |
| **Microsoft Graph** | `DeviceLocalCredential.ReadBasic.All` | Windows LAPS backup presence metadata only *(never passwords)* |
| **Microsoft Graph** | `SecurityEvents.Read.All` | Microsoft Secure Score & security posture |
| **Microsoft Graph** | `SecurityAlert.Read.All` | Defender security alerts context |
| **Microsoft Graph** | `SecurityIncident.Read.All` | Defender security incidents context |
| **Microsoft Graph** | `ThreatHunting.Read.All` | Defender Advanced Hunting TVM & rule KPIs |
| **Microsoft Graph** | `InformationProtectionPolicy.Read.All` | Sensitivity labels metadata |
| **Microsoft Graph** | `WindowsUpdates.Read.All` | Windows OS lifecycle / EOL catalog |
| **WindowsDefenderATP** | `Machine.Read.All` | Onboarded Defender for Endpoint machines |
| **WindowsDefenderATP** | `Score.Read.All` | Defender Exposure & Configuration Scores |
| **Office 365 Exchange Online** | `Exchange.ManageAsApp` | App-only IPPS session auth (scoped to read-only Purview RBAC below) |

### `Setup-ScopeIqPurviewRbac.ps1`

Registers the Worker Managed Identity in Security & Compliance PowerShell and assigns it **only** to the custom `scopeiq-purview-reader` Role Group:
- `Information Protection Reader`
- `View-Only DLP Compliance Management`
