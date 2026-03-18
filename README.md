# AD Auditor

> **Authorized use only.** Only run against Active Directory environments you own or have explicit written permission to audit. See [Responsible Use](#responsible-use).

A PowerShell Active Directory security audit tool that checks for common misconfigurations and account hygiene issues. Generates a color-coded HTML report and CSV exports for remediation tracking.

---

## Features

- **Inactive user accounts** — flags enabled accounts with no logon activity past a configurable threshold
- **Locked-out accounts** — real-time view of currently locked accounts (indicator of brute-force or misconfigured services)
- **Password Never Expires** — finds accounts bypassing your domain password policy
- **Password Not Required** — flags accounts that can authenticate with an empty password (critical finding)
- **Stale passwords** — identifies enabled accounts whose password hasn't changed in X days
- **Never logged in** — orphaned enabled accounts that have never authenticated
- **Privileged group membership** — recursively enumerates Domain Admins, Enterprise Admins, Schema Admins, Administrators, and more
- **Inactive computer accounts** — stale machine objects that expand your attack surface
- **OS version breakdown** — aggregates OS versions and flags end-of-life systems
- **Health score** — 0–100 score with grade (A–F) based on findings
- **HTML report** — fully self-contained, no internet connection required to view
- **CSV exports** — one file per audit category for remediation tracking in Excel

---

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+
- ActiveDirectory module (RSAT)

**Install RSAT on Windows Server:**
```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

**Install RSAT on Windows 10/11:**
```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

**Minimum permissions:** Domain Users + Read on AD objects (no admin rights required for most checks).

---

## Quick Start

```powershell
# Full audit against current domain with default thresholds
.\ad_auditor.ps1

# Open the report automatically when done
.\ad_auditor.ps1 -OpenReport

# Custom thresholds
.\ad_auditor.ps1 -InactiveUserDays 60 -StalePasswordDays 60

# Scope to a specific OU
.\ad_auditor.ps1 -SearchBase "OU=Employees,DC=corp,DC=local"

# HTML report only, no CSVs
.\ad_auditor.ps1 -HtmlOnly -OpenReport

# Skip specific checks
.\ad_auditor.ps1 -SkipAudit InactiveComputers, OSBreakdown

# Include extra privileged groups
.\ad_auditor.ps1 -AdditionalPrivilegedGroups "Help Desk Admins", "Server Admins"

# Run against a remote domain with alternate credentials
.\ad_auditor.ps1 -Domain "corp.example.com" -Credential (Get-Credential)
```

---

## Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-Domain` | string | Current user domain | Target AD domain FQDN |
| `-SearchBase` | string | *(full domain)* | OU DistinguishedName to scope the audit |
| `-InactiveUserDays` | int | 90 | Days since last logon to flag a user as inactive |
| `-InactiveComputerDays` | int | 90 | Days since last logon to flag a computer as inactive |
| `-StalePasswordDays` | int | 90 | Days since last password change to flag as stale |
| `-OutputPath` | string | `.\ADReport_<timestamp>` | Directory for report and CSV output |
| `-ReportFileName` | string | `AD_Audit_Report.html` | HTML report filename |
| `-HtmlOnly` | switch | — | Skip CSV exports |
| `-OpenReport` | switch | — | Open report in browser when complete |
| `-SkipAudit` | string[] | — | Audit modules to skip (tab-completable) |
| `-AdditionalPrivilegedGroups` | string[] | — | Extra groups for privileged membership audit |
| `-Credential` | PSCredential | *(current session)* | Alternate credentials for AD queries |

---

## Output

Each run creates a timestamped directory:

```
ADReport_20260318_143200\
├── AD_Audit_Report.html          # Main report — open this in a browser
├── InactiveUsers.csv
├── LockedAccounts.csv
├── PasswordNeverExpires.csv
├── PasswordNotRequired.csv
├── StalePasswords.csv
├── NeverLoggedIn.csv
├── PrivilegedGroupMembership.csv
├── InactiveComputers.csv
└── OSBreakdown.csv
```

The HTML report is fully self-contained — no internet connection required to view it. All CSS is inline.

---

## Scoring Model

The health score starts at 100 and deducts points based on findings:

| Finding | Deduction |
|---------|-----------|
| Password Not Required (any) | -25 |
| End-of-life OS detected | -15 |
| Domain Admins > 10 members | -15 |
| Password Never Expires > 20 accounts | -15 |
| Inactive Users > 50 | -15 |
| Stale Passwords > 50 | -12 |
| Domain Admins > 5 members | -10 |
| Inactive Computers > 50 | -10 |
| Password Never Expires 1–20 accounts | -8 |
| Never Logged In > 20 accounts | -8 |
| Inactive Users > 20 | -10 |
| Stale Passwords > 20 | -8 |
| Locked Accounts (any) | -5 |
| *(and more, scaled by count)* | |

| Score | Grade |
|-------|-------|
| 90–100 | A |
| 75–89 | B |
| 60–74 | C |
| 40–59 | D |
| 0–39 | F |

---

## Responsible Use

This script performs **read-only** queries against Active Directory and makes no changes to any accounts, groups, or policies.

- Only run against environments you own or have explicit written permission to audit
- Store output reports securely — they contain sensitive information about your AD environment
- A written authorization template is included at `docs/AUTHORIZATION_TEMPLATE.txt`
- Unauthorized use may violate the Computer Fraud and Abuse Act (CFAA) or equivalent laws

---

## Author

Daniel — Networking & Cybersecurity Student  
Built as a portfolio project demonstrating Active Directory security auditing and PowerShell automation.
