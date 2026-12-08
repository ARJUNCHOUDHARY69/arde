# Complete Architecture: Keycloak, Custom SPI, .NET Portal & Environment Guide

<img width="3200" height="1720" alt="architecture-diagram" src="https://github.com/user-attachments/assets/67d9cb8d-a2f9-4152-aa67-1ff5a93bf5ed" />


---

## 1. How It Works (Simple Overview)

This project connects an existing **MySQL database**, **Keycloak** (authentication server), a **Custom SPI** (Java plugin), and a **.NET Portal** (ASP.NET Core web application) into one unified, secure login system.

Instead of moving user accounts into a new database or rewriting your legacy database, Keycloak talks directly to MySQL through the **Custom SPI**. When a user logs into the **.NET Portal**, Keycloak checks their password against MySQL, collects their roles, and sends a secure digital pass (**JWT Token**) back to the portal.

### Core Features
* **Single Sign-On (SSO) & Single Sign-Out:** Log in once and access multiple connected applications without re-entering your password. Logging out signs you out everywhere.
* **Multi-Application Ready:** Multiple applications can be connected to the same Keycloak server. For now, we have built one **.NET Portal** application, and more applications can be added easily in the future.
* **3-Tier Role-Based Access Control (RBAC):** Access to pages and features is controlled across three clear levels:
  1. **Level 1 — Application (Client) Roles:** Permissions specific to a single application (e.g., accessing a specific module in the .NET Portal).
  2. **Level 2 — Organizational (Realm) Roles:** Company-wide roles that automatically grant matching permissions across all connected applications.
  3. **Level 3 — Department Group Roles:** Team or department-based access (e.g., Security, Networking, Audit, Applications) used to organize users cleanly without role mix-ups.
* **Secure by Design:**
  * **OpenID Connect (OIDC) with PKCE:** Uses the modern Authorization Code Flow with **PKCE (Proof Key for Code Exchange)**. The .NET Portal never sees or stores the user's password—login happens directly on Keycloak, and PKCE adds a one-time cryptographic secret so login codes cannot be intercepted or reused.
  * **SHA-1 Hashing & Constant-Time Comparison:** Passwords are stored in MySQL as 40-character **SHA-1** cryptographic hashes rather than readable text. During login, the Custom SPI verifies hashes using **constant-time byte comparison**, meaning every check takes the exact same amount of time so attackers cannot guess passwords by measuring response speed (timing attacks).
  * **Encrypted Cookies & Role-Guarded Routes:** Once logged in, the user's session is stored in an encrypted HTTP cookie on the .NET Portal. Every protected page enforces strict server-side authorization policies, automatically blocking disabled users or anyone without the required role.

<img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/f751b6b8-2363-424b-9fe2-b8063f989558" /> <img width="1536" height="1024" alt="image" src="https://github.com/user-attachments/assets/a2902070-ada6-48e4-bd40-c5fc94d0ffb6" />



---

## 2. Key Benefits

* **Zero Database Schema Changes:** Connects to your existing MySQL database as-is. No existing tables or columns need to be modified.
* **Easy, Zero-Downtime Password Migration:** Users with old plain-text passwords do not need to reset anything. The moment they log in, the Custom SPI verifies their password, converts it to a SHA-1 hash, and saves it back to MySQL automatically.
* **Full Lifecycle Management (Two-Way Sync):** Creating users, updating profiles, resetting passwords, disabling accounts, or deleting users in Keycloak automatically stays in sync with MySQL. https://drive.google.com/drive/folders/18N81k6Km3Fc1ZribKXU-0YoznCFXJyCY?usp=sharing
* **Centralized Access Control:** Security rules and roles are managed in one place instead of being duplicated in every application.

---

## 3. Tech Stack

| Layer | Technology | Role in the System |
| :--- | :--- | :--- |
| **Identity Server** | **Keycloak 26.7.2** | Handles login screens, SSO sessions, OIDC, and JWT token issuance |
| **Custom Plugin** | **Java Custom SPI** | Bridges Keycloak to MySQL via JDBC; handles SHA-1 hashing and role mapping |
| **Database** | **MySQL 8.0** | Stores user accounts, passwords, groups, and role assignments |
| **Web Application** | **ASP.NET Core (.NET 10)** | Downstream **.NET Portal** secured with OIDC + PKCE and policy-based route guards |
| **SSO Protocol** | **OpenID Connect (OIDC) + PKCE & JWT** | Securely transfers user identity and 3-tier roles from Keycloak to the portal |
| **Configuration** | **`.env` File** | Centralizes database, Keycloak, and portal settings without hardcoding secrets |

---

## 4. System Architecture

```mermaid
flowchart LR
    Browser["User Browser"]
    Portal[".NET Portal<br/>(ASP.NET Core .NET 10)"]
    Keycloak["Keycloak Server<br/>(ARDE Realm)"]
    SPI["Custom SPI<br/>(Java Plugin)"]
    DB[("MySQL Database")]

    Browser -->|"1. Opens Portal"| Portal
    Portal -->|"2. Redirects via OIDC and PKCE"| Keycloak
    Keycloak -->|"3. Checks User and Roles"| SPI
    SPI -->|"4. Queries via JDBC"| DB
    Keycloak -->|"5. Returns JWT Token with Roles"| Portal
```

### How Everything Connects
1. **MySQL to Keycloak (via Custom SPI):** The Custom SPI runs inside Keycloak and connects to MySQL using a **JDBC connection**. Whenever Keycloak needs to verify a user, check a password, or load roles, the SPI queries MySQL directly in real time.
2. **Keycloak to .NET Portal (via OIDC + PKCE):** The .NET Portal does not handle passwords directly. When an unauthenticated user visits a protected page, the portal redirects them to Keycloak using **OIDC Authorization Code Flow with PKCE**.
3. **Secure Authentication & RBAC Management:** After Keycloak verifies the user, it issues a signed **JWT Token** containing the user's 3-tier roles and department groups. The .NET Portal reads these claims, converts them into native .NET roles, and enforces access rules on every protected page (such as Admin, Audit, Analyst, User Portal, Assets, and Network).

---

## 5. Transparent Workflow (How Login & Migration Work)

```mermaid
flowchart TD
    A["1. Employee clicks Log In on .NET Portal"] -->|"OIDC + PKCE Redirect"| B["2. Keycloak Login Page"]
    B -->|"Submits Credentials"| C["3. Custom SPI queries MySQL"]
    C --> D{"4. Account Active?"}
    D -->|"No"| E["Login Blocked"]
    D -->|"Yes"| F{"5. Password already SHA-1?"}
    F -->|"Yes"| G["Verify SHA-1 Hash (Constant-Time)"]
    F -->|"No (Legacy Plain Text)"| H["Verify Plain Text & Auto-Save SHA-1 to MySQL"]
    G --> I{"6. Password Valid?"}
    H --> I
    I -->|"No"| E
    I -->|"Yes"| J["7. Load 3-Tier Roles & Issue JWT Token"]
    J --> K["8. .NET Portal Maps Claims & Unlocks Allowed Pages"]
```

1. **Secure Redirect:** The user clicks **Log In** on the **.NET Portal** and is sent to Keycloak via **OIDC + PKCE** so the portal never handles raw passwords.
2. **Active & Credential Check:** The **Custom SPI** checks MySQL to confirm the account is active and not locked out, then checks the stored password format.
3. **Zero-Downtime Auto-Migration:** Existing SHA-1 passwords are verified directly in constant time. Legacy plain-text passwords are verified once, automatically converted to SHA-1, and saved back to MySQL with zero disruption.
4. **3-Tier Role Access:** Once verified, Keycloak embeds the user's Application, Organizational, and Department Group roles into a **JWT Token**, and the **.NET Portal** unlocks only the pages matching those roles.

---

## 6. Environment Configuration (`.env` File)

The project uses a single root `.env` file so that **Keycloak (Java SPI)**, the **.NET Portal (C#)**, and **automation scripts** all read the same settings without hardcoding paths or passwords in source code. A template is provided in `.env.example`.

### What `.env` Controls
* **Database Settings:** `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_JDBC_URL`, plus DBA credentials (`DB_ROOT_USER`, `DB_ROOT_PASSWORD`, `MYSQL_BIN_PATH`) for running scripts.
* **Keycloak Settings:** `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_ADMIN`, `KEYCLOAK_ADMIN_PASSWORD`, `KEYCLOAK_HOME`, and `JAVA_HOME`.
* **.NET Portal Settings:** `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET`, `KEYCLOAK_AUTHORITY`, and `PORTAL_URL`.

### Finding Your System Paths for `.env` (Linux)
Before editing `.env`, run these commands in your terminal to find the exact paths on your machine:

```bash
whereis java
whereis mysql
```
<img width="848" height="87" alt="image" src="https://github.com/user-attachments/assets/e4464f38-9966-4e2a-ac8c-53dbd578e88d" />


Copy `.env.example` to `.env` and update the paths and passwords to match your Linux system:

```bash
cp .env.example .env
```

---

## 7. Prerequisites & Linux Setup Guide

**Target Operating System:** Linux (Ubuntu / Debian)

### Step 0: Update System Packages
```bash
sudo apt update
sudo apt upgrade -y
```
<img width="887" height="453" alt="image" src="https://github.com/user-attachments/assets/bc391f17-e934-4e46-8ee6-70acb2425b1a" />
<img width="1186" height="576" alt="image" src="https://github.com/user-attachments/assets/dfd9771c-cb6a-4968-bd95-c8f5e71c377e" />



### Step 1: Install Java (JDK)
```bash
sudo apt install -y default-jdk
```
<img width="1142" height="407" alt="image" src="https://github.com/user-attachments/assets/d3cbe831-af0d-4924-8cbe-91db1beb024b" />


### Step 2: Install MySQL Server
```bash
sudo apt install -y mysql-server
```
<img width="900" height="420" alt="image" src="https://github.com/user-attachments/assets/4b015f7e-db0f-48be-8308-b6a6c9429f7e" />


### Step 3: Set MySQL Root Password & Install MySQL Workbench
Open the MySQL shell and set the root password:
```bash
sudo mysql
```
Run these SQL commands inside the MySQL prompt:
```sql
ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '1234';
```
<img width="1002" height="332" alt="image" src="https://github.com/user-attachments/assets/9c63f73b-3765-4e82-bb4b-af8f5f73508e" />


Install **MySQL Workbench Community** (install `snapd` first if it is not already installed):
```bash
sudo apt install -y snapd
sudo snap install mysql-workbench-community
```
<img width="1202" height="206" alt="image" src="https://github.com/user-attachments/assets/67df352a-2ddc-40f6-b635-995f0b88ed19" />


### Step 4: Install .NET 10 SDK
```bash
sudo apt install -y dotnet-sdk-10.0
```
<img width="987" height="363" alt="image" src="https://github.com/user-attachments/assets/cfcb2cf0-8b0b-4ec0-ac42-c2d787286ecb" />


### Step 5: Run the Required SQL Script
Import the SQL setup script into MySQL:
```bash
mysql -u root -p < needed.sql
```

### Step 6: Start Keycloak
Navigate to your Keycloak directory, make `bin/kc.sh` executable, and start Keycloak in development mode:
```bash
cd /path/to/keycloak
chmod +x bin/kc.sh
bin/kc.sh start-dev
```
* **Keycloak URL:** `http://localhost:8080`
* **Realm:** `ARDE`

<img width="1207" height="390" alt="image" src="https://github.com/user-attachments/assets/ddc63f6d-87f7-4eee-ae99-531db264af1a" />


### Step 7: Run the .NET Portal
In a new terminal, navigate to the portal directory and run the application:
```bash
cd CorporateSecurityPortal
dotnet run
```
<img width="1017" height="412" alt="image" src="https://github.com/user-attachments/assets/9bb405b8-b86d-445d-b244-00dfb2763e82" />


* **Portal URL:** `https://localhost:7001` (or `http://localhost:5001`)
* Open the URL in your browser and click **Log In** to authenticate through Keycloak.
