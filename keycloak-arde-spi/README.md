# ArDeSecurity Keycloak User Storage & RBAC SPI (Phase 1)

This project provides a custom **Keycloak User Storage Provider** and **OpenID Connect Protocol Mapper** that directly federates identity and 3-tier Role-Based Access Control (RBAC) from the `ardesecurity` MySQL database into Keycloak.

---

## 🎯 What This SPI Does

1. **User Authentication:** Validates user credentials directly against `ardesecurity.users` without migrating or syncing passwords into Keycloak.
2. **3-Tier RBAC Token Enrichment:** Injects the three core database role layers directly into Keycloak JWT Access and ID tokens:
   - **Layer 1 (Application Roles):** Sourced from `userinroles` + `applicationroles` + `roles` + `applications` (scoped per application).
   - **Layer 2 (Organizational Roles):** Sourced from `userin_org_roles` + `roles` (company-wide).
   - **Layer 3 (Department Group Roles):** Sourced from `useringrouproles` + `grouproles` + `roles` (group-inherited).

---

## 🏗️ Project Architecture

```
keycloak-arde-spi/
├── pom.xml                                     # Maven build with bundled MySQL connector (Shade plugin)
├── realm-export.json                           # Pre-configured ARDE Realm export (Clients, Roles, Groups)
├── README.md                                   # This guide
└── src/
    └── main/
        ├── java/org/arde/keycloak/
        │   ├── model/                          # POJO Models
        │   │   ├── ArdeUser.java               # Represents ardesecurity.users record
        │   │   ├── ArdeAppRole.java            # Layer 1 Application Role
        │   │   ├── ArdeOrgRole.java            # Layer 2 Org-Wide Role
        │   │   └── ArdeGroupRole.java          # Layer 3 Group Role
        │   ├── ArdeDbAdapter.java              # SQL Queries executing against ardesecurity
        │   ├── ArdeUserAdapter.java            # Keycloak UserModel adapter
        │   ├── ArdeUserStorageProvider.java    # Lookup, Query, and Credential Validator
        │   ├── ArdeUserStorageProviderFactory.java # SPI Factory + Admin Console UI Settings
        │   └── ArdeRoleMapperProvider.java     # OIDC Token Mapper injecting 3-tier roles
        └── resources/META-INF/services/
            ├── org.keycloak.storage.UserStorageProviderFactory
            └── org.keycloak.protocol.ProtocolMapper
```

---

## 🗄️ Database Prerequisites (Already Completed)

The database preparation script `keycloak_db_prep.sql` has already been executed on MySQL:
- Added `DCODE` column to `ardesecurity.users` and populated seniority levels:
  - `1001` (Anita Sharma) = 900 (Executive - all 5 designation roles)
  - `1002` (Rahul Mehta) = 700 (Senior Lead - 4 designation roles)
  - `1003` (Priya Nair) = 600 (Mid-Senior - 3 designation roles)
  - `1004` (Vikram Rao) = 500 (Mid Level - 2 designation roles)
  - `1005` (Neha Kapoor) = 400 (Entry Professional - 1 designation role)
  - `1006` (Arjun Patel) = NULL
  - `1007` (Sanjay Verma) = NULL (Inactive, `IS_ACTIVE=0`)
  - `1008` (Meera Iyer) = 700 (Senior Lead - 4 designation roles)
- Created dedicated read-only database user `keycloak_ro` with password `Kc@ArDe2026!`.

---

## 🚀 Build Instructions

Using Maven (or the bundled IntelliJ Maven at `C:\Program Files\JetBrains\IntelliJ IDEA 2026.2.3\plugins\maven-plugin\lib\maven3\bin\mvn.cmd`):

```bash
mvn clean package -DskipTests
```

This generates `target/keycloak-arde-spi-1.0.0.jar` (a fat JAR containing the compiled classes and `mysql-connector-j`).

---

## 📦 Keycloak Deployment Steps

### 1. Copy JAR to Keycloak
Copy the compiled JAR into your Keycloak `providers/` directory:
```bash
copy target\keycloak-arde-spi-1.0.0.jar %KEYCLOAK_HOME%\providers\
```

### 2. Rebuild Keycloak
For Quarkus-based Keycloak (KC 17+):
```bash
%KEYCLOAK_HOME%\bin\kc.bat build
```

### 3. Import Realm Configuration
Start Keycloak with the realm imported:
```bash
%KEYCLOAK_HOME%\bin\kc.bat start-dev --import-realm
```
*(Ensure `realm-export.json` is placed in `%KEYCLOAK_HOME%\data\import\` or imported manually via Keycloak Admin Console -> Create Realm -> Browse).*

---

## 🧪 Testing Verification

### Direct Access Grant Test (cURL / Postman)

Test obtaining a token for employee `1001` (Anita Sharma):

```bash
curl -X POST "http://localhost:8080/realms/ARDE/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=corporate-security-portal" \
  -d "client_secret=<YOUR_CLIENT_SECRET>" \
  -d "grant_type=password" \
  -d "username=1001" \
  -d "password=Test@123"
```

### Inspect the Decoded JWT Token
Paste the returned `access_token` into [jwt.io](https://jwt.io):
```json
{
  "sub": "f:arde-mysql-storage:1001",
  "preferred_username": "1001",
  "email": "anita.sharma@example.org",
  "emp_number": 1001,
  "arde_roles": [
    "Security Administrator.Corporate Security Portal",
    "Security Administrator",
    "Security Administrator.GROUP_101"
  ],
  "arde_app_roles": [
    "Security Administrator.Corporate Security Portal"
  ],
  "arde_org_roles": [
    "Security Administrator"
  ],
  "arde_group_roles": [
    "Security Administrator.GROUP_101"
  ],
  "arde_groups": [
    "GROUP_101"
  ]
}
```
Notice how Anita receives:
- **Layer 1 (Application Role):** `Security Administrator.Corporate Security Portal`
- **Layer 2 (Organizational Role):** `Security Administrator`
- **Layer 3 (Group Role):** `Security Administrator.GROUP_101`
