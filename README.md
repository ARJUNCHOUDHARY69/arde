# Corporate Security Portal

A high-performance **ASP.NET Core (.NET 10)** enterprise web application providing **Role-Based Access Control (RBAC)** integrated with **Keycloak 26** federated identity management.

---

## Architecture Overview

- **Authentication Protocol**: OpenID Connect (OIDC) with Authorization Code Flow + PKCE.
- **Identity Provider**: Keycloak 26.
- **Claims Transformation**: Decodes and maps 3-tier enterprise role hierarchies (Realm, Client, and Federated Application/Department roles) into native .NET `ClaimsPrincipal` identities via `KeycloakClaimsTransformer`.
- **Session Management**: Cookie-based authentication with automatic refresh and front-channel Single Sign-Out (SSO).

---

## 3-Tier Enterprise RBAC

| Role Name | Access Path | Description |
| :--- | :--- | :--- |
| **Security Administrator** | `/Admin` | Administrative dashboard, security audit trails, and system governance |
| **Security Auditor** | `/Audit` | Read-only compliance auditing and system inspection |
| **Security Analyst** | `/Analyst` | Threat analysis, access intelligence, and security metrics |
| **Application User** | `/AppUser` | Self-service access profile, active security permissions |
| **Asset Manager** | `/Assets` | Critical hardware and infrastructure asset tracking |
| **Network Administrator** | `/Network` | Network topology monitoring and firewall rules |

---

## Project Structure

`	ext
CorporateSecurityPortal/
â”œâ”€â”€ CorporateSecurityPortal.sln     # Root Visual Studio Solution
â”œâ”€â”€ .gitignore                      # Git ignore rules for .NET
â”œâ”€â”€ README.md                       # Project documentation
â””â”€â”€ CorporateSecurityPortal/        # ASP.NET Core Application
    â”œâ”€â”€ CorporateSecurityPortal.csproj
    â”œâ”€â”€ Program.cs                  # OIDC pipeline & authorization policies
    â”œâ”€â”€ KeycloakClaimsTransformer.cs# 3-tier RBAC claims mapping engine
    â”œâ”€â”€ DotEnvLoader.cs             # Environment configuration loader
    â”œâ”€â”€ appsettings.json            # Base configuration
    â”œâ”€â”€ appsettings.Development.json
    â”œâ”€â”€ Pages/                      # Razor Pages protected by RBAC policies
    â”‚   â”œâ”€â”€ Admin.cshtml (.cs)
    â”‚   â”œâ”€â”€ Audit.cshtml (.cs)
    â”‚   â”œâ”€â”€ Analyst.cshtml (.cs)
    â”‚   â”œâ”€â”€ AppUser.cshtml (.cs)
    â”‚   â”œâ”€â”€ Assets.cshtml (.cs)
    â”‚   â”œâ”€â”€ Network.cshtml (.cs)
    â”‚   â”œâ”€â”€ Dashboard.cshtml (.cs)
    â”‚   â”œâ”€â”€ AccessDenied.cshtml (.cs)
    â”‚   â””â”€â”€ Shared/_Layout.cshtml
    â”œâ”€â”€ Properties/launchSettings.json
    â””â”€â”€ wwwroot/                    # CSS, JS, Bootstrap, jQuery assets
`

---

## Getting Started

### Prerequisites
- [.NET 10 SDK](https://dotnet.microsoft.com/)
- Keycloak 26 running with realm `ARDE` and client `corporate-security-portal`

### Configuration
Update `CorporateSecurityPortal/appsettings.json`:

`json
{
  "Keycloak": {
    "Authority": "http://localhost:8080/realms/ARDE",
    "ClientId": "corporate-security-portal"
  }
}
`

### Build & Run

`ash
# Build the application
dotnet build

# Run the portal
dotnet run --project CorporateSecurityPortal
`

The portal will be accessible at:
- **HTTPS**: `https://localhost:7001`
- **HTTP**: `http://localhost:5000`
