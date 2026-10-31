# ArDeSecurity Enterprise IAM & Corporate Security Portal
### Complete Architecture, Keycloak Custom SPI, .NET 10 Portal & Environment Guide

---

## 1. Executive Summary & Architecture

The **ArDeSecurity** platform provides enterprise-grade **Federated Identity & Access Management (IAM)** and **3-Tier Role-Based Access Control (RBAC)**. It federates a legacy MySQL 8.0 relational database (`ardesecurity`) directly into **Keycloak 26.7.2** using a custom **User Storage Provider SPI**, and secures downstream enterprise web applications—specifically the **Corporate Security Portal** built on **ASP.NET Core (.NET 10)**.

### Architectural Blueprint

```mermaid
flowchart TD
    subgraph Client["Client Browser / End User"]
        Browser["User Browser"]
    end

    subgraph PortalApp["Corporate Security Portal (ASP.NET Core .NET 10)"]
        OIDC["OpenID Connect Middleware (PKCE)"]
        ClaimsTrans["KeycloakClaimsTransformer"]
        Policies["6 RBAC Authorization Policies"]
        Pages["Razor Pages: /Admin, /Audit, /Analyst, /AppUser, /Assets, /Network"]
    end

    subgraph KeycloakServer["Keycloak 26.7.2 (Federated Identity Provider)"]
        Realm["Realm: ARDE"]
        ClientDef["Client: corporate-security-portal"]
        Mappers["Protocol Mappers (3-Tier Roles)"]
        
        subgraph CustomSPI["Custom Keycloak SPI (keycloak-arde-spi-1.0.0.jar)"]
            Provider["ArdeUserStorageProvider"]
            Encoder["ArdePasswordEncoder (SHA-1)"]
            Adapter["ArdeDbAdapter (JDBC Pool)"]
            EnvSPI["ArdeEnvLoader (.env support)"]
        end
    end

    subgraph Database["Legacy MySQL Database (ardesecurity)"]
        UsersTbl["users & user_credentials"]
        RolesTbl["app_roles & userinroles"]
        GroupsTbl["department_groups & grouproles"]
        OrgRolesTbl["org_roles & useringrouproles"]
    end

    Browser -->|1. HTTPS Request| PortalApp
    PortalApp -->|2. OIDC Challenge (PKCE)| KeycloakServer
    KeycloakServer -->|3. Delegate Credential & User Lookup| CustomSPI
    CustomSPI -->|4. SQL Prepared Queries (Zero Schema Change)| Database
    CustomSPI -->|5. Dual-Mode Verify & Transparent Migration| UsersTbl
    KeycloakServer -->|6. JWT Access & ID Tokens with 3-Tier Claims| PortalApp
    PortalApp -->|7. Transform Claims -> .NET Roles| ClaimsTrans
    ClaimsTrans -->|8. Evaluate Policy| Policies
    Policies -->|9. Render Protected Page| Browser
```

---

## 2. Component 1: Keycloak Custom SPI (`keycloak-arde-spi`)

The custom SPI (`keycloak-arde-spi-1.0.0.jar`) is a high-performance Java extension deployed directly into Keycloak's `providers/` directory.

### Core SPI Capabilities

1. **Zero Database Schema Changes**: Federates existing user accounts, credentials, application roles, organizational roles, and department groups without adding or altering columns in the `ardesecurity` schema.
2. **Dual-Mode SHA-1 Password Authentication**:
   - Detects whether the stored password is a 40-character hexadecimal SHA-1 hash (`^[0-9a-fA-F]{40}$`) or legacy plain-text.
   - Computes SHA-1 hash via standard `MessageDigest.getInstance("SHA-1")` matching MySQL `SHA1('...')`.
   - Employs **constant-time byte comparison** (`MessageDigest.isEqual`) to prevent side-channel timing attacks.
3. **Transparent On-the-Fly Password Auto-Migration**:
   - When a legacy user logs in with plain-text credentials (`Test@123`), the SPI validates the cleartext, instantly calculates the 40-character SHA-1 hash, and updates `users.PASSWORD` in MySQL.
   - Zero user disruption: subsequent logins automatically verify against the secure SHA-1 hash.
4. **Lifecycle Management**:
   - Implements `UserStorageProvider`, `UserLookupProvider`, `UserQueryProvider`, `CredentialInputValidator`, `UserRegistrationProvider`, and `CredentialInputUpdater`.
   - Automatically hashes passwords on write paths (new user provisioning and password resets).

### SPI Source File Overview

| Source File | Package | Responsibility |
| :--- | :--- | :--- |
| `ArdeUserStorageProvider.java` | `org.arde.keycloak` | Core SPI orchestrator: user queries, credential validation, auto-migration, role mapping |
| `ArdeUserStorageProviderFactory.java` | `org.arde.keycloak` | SPI Lifecycle factory registered with Keycloak service locator |
| `ArdePasswordEncoder.java` | `org.arde.keycloak` | 40-char SHA-1 hex encoder, constant-time verification, hex regex validator |
| `ArdeDbAdapter.java` | `org.arde.keycloak` | JDBC database adapter, prepared statements, role hierarchy extraction |
| `ArdeRoleMapperProvider.java` | `org.arde.keycloak` | OIDC Protocol Mapper embedding 3-tier DB roles into JWT tokens |
| `ArdeEnvLoader.java` | `org.arde.keycloak` | Config loader: loads `.env` variables with graceful fallback to system env |
| `ArdeUser.java` | `org.arde.keycloak.model` | UserModel wrapper representing MySQL user in Keycloak memory |

### Transparent Password Migration Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Employee as Employee / User
    participant KC as Keycloak 26 Server
    participant SPI as ArdeUserStorageProvider
    participant Enc as ArdePasswordEncoder
    participant DB as MySQL (ardesecurity.users)

    Employee->>KC: Submits Login (username, password)
    KC->>SPI: isValid(realm, user, credentialInput)
    SPI->>DB: Query user credentials by EMP_NO
    DB-->>SPI: Returns stored password string
    
    alt Stored Password is 40-char SHA-1 Hash
        SPI->>Enc: constantTimeEquals(encodeSha1Hex(inputPassword), storedPassword)
        Enc-->>SPI: True / False
    else Stored Password is Legacy Plaintext
        SPI->>Enc: constantTimeEquals(inputPassword, storedPassword)
        alt Plaintext Matches
            Enc-->>SPI: Match Success
            SPI->>Enc: encodeSha1Hex(inputPassword)
            Enc-->>SPI: 40-character SHA-1 hex string
            SPI->>DB: UPDATE users SET PASSWORD = ? WHERE EMP_NO = ?
            Note over SPI,DB: Password transparently upgraded to SHA-1!
        else Plaintext Mismatch
            Enc-->>SPI: Authentication Failed
        end
    end
    SPI-->>KC: Credential Validation Result (True / False)
    KC-->>Employee: Auth Success (OIDC Code) / Invalid Credentials
```

---

## 3. Component 2: Corporate Security Portal (ASP.NET Core .NET 10)

The **Corporate Security Portal** is an enterprise web application built on **.NET 10** using Razor Pages, fully secured by Keycloak via OpenID Connect (OIDC).

### Core Portal Capabilities

1. **OpenID Connect with PKCE**:
   - Modern Authorization Code Flow with Proof Key for Code Exchange (PKCE) enabled by default.
   - Enforces encrypted session cookies with secure same-site policies.
2. **Keycloak Claims Transformer (`KeycloakClaimsTransformer.cs`)**:
   - Resolves multi-tiered claims into native .NET `ClaimTypes.Role` identities:
     - **Realm Roles**: Extracted from `realm_access.roles`
     - **Client Roles**: Extracted from `resource_access.{client}.roles`
     - **Application Roles (Layer 1)**: Extracted from `arde_app_roles`
     - **Organizational Roles (Layer 2)**: Extracted from `arde_org_roles`
     - **Department Group Roles (Layer 3)**: Extracted from `arde_group_roles`
     - **Department Groups**: Extracted from `arde_groups` -> mapped to standard `groups` claim
3. **6 Role-Guarded Enterprise Routes**:

| Page Route | Required Role | Policy Name | UI Badge Color | Intended Audience |
| :--- | :--- | :--- | :--- | :--- |
| `/Admin` | `Security Administrator` | `RequireAdmin` | Crimson Red | Security Administrators & Governance |
| `/Audit` | `Security Auditor` | `RequireAuditor` | Amber Yellow | Compliance Officers & System Auditors |
| `/Analyst` | `Security Analyst` | `RequireAnalyst` | Cyan Blue | Security Analysts & Threat Intel |
| `/AppUser` | `Application User` | `RequireAppUser` | Emerald Green | Standard Personnel & Self-Service |
| `/Assets` | `Asset Manager` | `RequireAssetManager` | Indigo | Hardware & Infrastructure Managers |
| `/Network` | `Network Administrator` | `RequireNetworkAdmin` | Purple | Network Engineers & Firewall Admins |

4. **Single Sign-Out (SSO)**:
   - Full federated logout: clears the local ASP.NET session cookie and initiates Keycloak front-channel session invalidation.

---

## 4. Component 3: Complete Environment Configuration (`.env`)

Configuration is managed via a root `.env` file loaded dynamically across both Java (Keycloak SPI) and C# (.NET Portal). A sanitized template is provided in `.env.example`.

### Exhaustive Environment Variable Reference

```ini
# ========================================================
# ArDeSecurity Enterprise IAM - Environment Configuration (.env)
# ========================================================

# --- MySQL Database Configuration ---
DB_HOST=localhost
DB_PORT=3306
DB_NAME=ardesecurity
DB_USER=keycloak_ro
DB_PASSWORD=Kc@ArDe2026!
DB_JDBC_URL=jdbc:mysql://localhost:3306/ardesecurity?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC

# --- MySQL DBA Credentials (for migrations & test automation) ---
DB_ROOT_USER=root
DB_ROOT_PASSWORD=arjun@#9090A
MYSQL_BIN_PATH=C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe

# --- Keycloak Server Configuration ---
KEYCLOAK_URL=http://localhost:8080
KEYCLOAK_REALM=ARDE
KEYCLOAK_ADMIN=admin
KEYCLOAK_ADMIN_PASSWORD=admin
KEYCLOAK_HOME=C:\Users\arjun\Downloads\keycloak-26.7.2\keycloak-26.7.2
JAVA_HOME=C:\Program Files\Java\jdk-26.0.2.1

# --- Downstream Client: Corporate Security Portal ---
KEYCLOAK_CLIENT_ID=corporate-security-portal
KEYCLOAK_CLIENT_SECRET=
KEYCLOAK_AUTHORITY=http://localhost:8080/realms/ARDE
PORTAL_URL=https://localhost:7001
```

### Variable Descriptions & Loading Logic

| Variable | Description | Loaded By | Sensitive? |
| :--- | :--- | :--- | :---: |
| `DB_HOST` | Hostname of the MySQL database instance | Keycloak SPI, Test Scripts | No |
| `DB_PORT` | Port number of MySQL (default: `3306`) | Keycloak SPI, Test Scripts | No |
| `DB_NAME` | Relational database schema name (`ardesecurity`) | Keycloak SPI, Test Scripts | No |
| `DB_USER` | Least-privilege Keycloak service account (`keycloak_ro`) | Keycloak SPI | Yes |
| `DB_PASSWORD` | Service account password for database queries | Keycloak SPI | **Yes** |
| `DB_JDBC_URL` | Complete JDBC connection string with SSL & timezone flags | Keycloak SPI (`ArdeDbAdapter`) | Yes |
| `DB_ROOT_USER` | MySQL Administrative user for migrations/schema verification | Automation Scripts | Yes |
| `DB_ROOT_PASSWORD` | MySQL Administrative password | Automation Scripts | **Yes** |
| `MYSQL_BIN_PATH` | Absolute path to `mysql.exe` client binary | Test Automation Scripts | No |
| `KEYCLOAK_URL` | Base URL of Keycloak instance (`http://localhost:8080`) | Portal, Test Scripts | No |
| `KEYCLOAK_REALM` | Target Keycloak realm name (`ARDE`) | Portal, SPI, Test Scripts | No |
| `KEYCLOAK_ADMIN` | Master realm administrator username | Automation Scripts | Yes |
| `KEYCLOAK_ADMIN_PASSWORD`| Master realm administrator password | Automation Scripts | **Yes** |
| `KEYCLOAK_HOME` | Filesystem path to Keycloak installation directory | Automation Scripts | No |
| `JAVA_HOME` | Filesystem path to JDK runtime (JDK 21 or JDK 26) | Automation Scripts | No |
| `KEYCLOAK_CLIENT_ID` | OIDC Client Identifier (`corporate-security-portal`) | Portal (`Program.cs`) | No |
| `KEYCLOAK_AUTHORITY` | Full OIDC discovery authority URL (`.../realms/ARDE`) | Portal (`Program.cs`) | No |
| `PORTAL_URL` | Local binding URL for Corporate Security Portal | Portal, Automation Scripts | No |

---

## 5. Database Schema & Role Mapping Hierarchy

The database `ardesecurity` stores enterprise employees, credentials, and access mappings across 4 normalized tiers:

```mermaid
erDiagram
    users ||--o{ user_credentials : has
    users ||--o{ userinroles : assigned
    applications ||--o{ app_roles : defines
    app_roles ||--o{ userinroles : maps
    org_roles ||--o{ grouproles : grants
    department_groups ||--o{ grouproles : contains
    users ||--o{ useringrouproles : belongs_to
    department_groups ||--o{ useringrouproles : groups

    users {
        int EMP_NO PK
        string USER_NAME
        string EMAIL
        string PASSWORD "SHA-1 Hash (40 hex chars)"
        int ACTIVE_FLAG
    }
    app_roles {
        int ROLE_ID PK
        string ROLE_NAME "e.g. Security Administrator, Application User"
    }
    department_groups {
        int GROUP_ID PK
        string GROUP_NAME "e.g. IT, Audit, Security, Operations"
    }
    org_roles {
        int ORG_ROLE_ID PK
        string ORG_ROLE_NAME
    }
```

### Seed Employee Directory & Role Access Matrix

| EMP_NO | Username | Cleartext Password | SHA-1 Hash (Stored in DB) | Department | Enterprise Roles Assigned | Accessible Portal Pages |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **1001** | `rajesh.kumar` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | Information Technology | `Security Administrator`, `Asset Manager` | `/Admin`, `/Assets`, `/Dashboard` |
| **1002** | `priya.sharma` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | Internal Audit | `Security Auditor` | `/Audit`, `/Dashboard` |
| **1003** | `amit.patel` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | Security Operations | `Security Analyst`, `Network Administrator` | `/Analyst`, `/Network`, `/Dashboard` |
| **1004** | `sunita.rao` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | Infrastructure & Assets | `Asset Manager` | `/Assets`, `/Dashboard` |
| **1005** | `vikram.singh` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | Network Operations | `Network Administrator` | `/Network`, `/Dashboard` |
| **1006** | `deepa.nair` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | General Operations | `Application User` | `/AppUser`, `/Dashboard` |
| **1007** | `arun.verma` | `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | IT & Infrastructure | `Security Administrator`, `Network Admin` | `/Admin`, `/Network`, `/Dashboard` |
| **1008** | `kavita.deshmukh`| `Test@123` | `7110eda4d09e062aa5e4a390b0a572ac0d2c0220` | Compliance & Risk | `Security Auditor` | `/Audit`, `/Dashboard` |
| **1009** | `sha1.testuser`| `Sha1Pass!2026` | `482a5c48bbfb23a9d3e86c075ec4434ff6eef24f` | Quality Assurance | `Application User` | `/AppUser`, `/Dashboard` |

---

## 6. Build, Deployment & Execution Guide

### Prerequisites
- **Operating System**: Windows 10/11 / Windows Server
- **Java Development Kit**: JDK 21 or JDK 26 (`JAVA_HOME`)
- **.NET SDK**: .NET 10.0 SDK (`dotnet --version`)
- **Database Engine**: MySQL Server 8.0 running on `localhost:3306`
- **Identity Provider**: Keycloak 26.7.2
- **Build Tool**: Apache Maven 3.9+

---

### Step 1: Database Initialization

1. Import the baseline schema and seed data into MySQL:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p ardesecurity < CorporateUnitSecurityDBDump27Aug2025.sql
   & "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p ardesecurity < CorporateUnitSecurityDB_SeedData.sql
   ```
2. Create the Keycloak read-only service account:
   ```powershell
   & "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p ardesecurity < keycloak_db_prep.sql
   ```

---

### Step 2: Build & Deploy Keycloak Custom SPI

1. Navigate to the SPI source directory:
   ```powershell
   Set-Location "C:\Users\arjun\OneDrive\Desktop\main work\keycloak-arde-spi"
   ```
2. Compile and package the fat JAR with Maven:
   ```powershell
   mvn clean package -DskipTests
   ```
3. Copy the compiled JAR into Keycloak's `providers/` folder:
   ```powershell
   Copy-Item "target\keycloak-arde-spi-1.0.0.jar" -Destination "C:\Users\arjun\Downloads\keycloak-26.7.2\keycloak-26.7.2\providers\" -Force
   ```
   *(Alternatively, run the automated build script: `powershell.exe -File .\build_spi.ps1`)*

---

### Step 3: Start Keycloak Server

Start Keycloak in development mode:
```powershell
$env:JAVA_HOME = "C:\Program Files\Java\jdk-26.0.2.1"
Set-Location "C:\Users\arjun\Downloads\keycloak-26.7.2\keycloak-26.7.2"
.\bin\kc.bat start-dev
```
- **Admin Console**: `http://localhost:8080/admin` (admin / admin)
- **Realm**: `ARDE`
- **User Federation**: Provider `arde-user-storage` connected to `ardesecurity`.

---

### Step 4: Run Corporate Security Portal

1. Navigate to the portal project directory:
   ```powershell
   Set-Location "C:\Users\arjun\OneDrive\Desktop\main work\CorporateSecurityPortal"
   ```
2. Restore and run the application:
   ```powershell
   dotnet run
   ```
3. Access the portal in your web browser:
   - **URL**: `https://localhost:7001` (or `http://localhost:5000`)
   - Click **Login** -> Authenticate via Keycloak login page using any test account (e.g. `rajesh.kumar` / `Test@123`).

---

## 7. Automated Testing & Verification Framework

The solution includes automated verification scripts testing all 7 layers of the system.

### Running the Master Verification Suite

Execute the master regression test harness from PowerShell:
```powershell
powershell.exe -ExecutionPolicy Bypass -File .\run_master_verification.ps1
```

### Test Suite Coverage (101 / 101 Passed)

| Suite | Component Under Test | Scope of Assertions | Result |
| :---: | :--- | :--- | :---: |
| **Suite 1** | **SHA-1 Passwords & Auto-Migration** | Validates SHA-1 format, password verification, and on-the-fly plaintext-to-SHA-1 migration | **PASSED** |
| **Suite 2** | **Department Groups (17 Tests)** | Tests group memberships, user assignments, and database write safeguards | **PASSED** |
| **Suite 3** | **Client Roles (22 Tests)** | Tests application registration, client-scoped role assignments, and OIDC client scopes | **PASSED** |
| **Suite 4** | **Realm Roles (37 Tests)** | Tests realm-wide roles, composite hierarchies, and role inheritance | **PASSED** |
| **Suite 5** | **Claims Transformer (11 Tests)** | Unit tests for `KeycloakClaimsTransformer` (JSON arrays, malformed tokens, idempotency) | **PASSED** |
| **Suite 6** | **Portal Compilation** | Builds ASP.NET Core project with .NET 10 SDK verifying zero syntax/binding errors | **PASSED** |
| **Suite 7** | **Master Employee RBAC** | Live OIDC token verification for all seed users (1001 to 1008) against role policies | **PASSED** |
| **TOTAL** | **Comprehensive System Validation** | **101 Individual Assertions Validated** | **100% SUCCESS** |

---

## 8. Git Repository Management

### Public Repository
- **URL**: [https://github.com/ARJUNCHOUDHARY69/arde](https://github.com/ARJUNCHOUDHARY69/arde)
- **Contents**: Clean, production-ready ASP.NET Core application (`CorporateSecurityPortal`), solution file, and `.gitignore`.
- **Security Compliance**: All sensitive configuration files (`.env`), credentials, database dumps, and compiled binaries (`bin/`, `obj/`) are strictly excluded from remote tracking.
