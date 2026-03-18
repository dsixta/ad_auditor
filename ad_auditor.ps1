#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Active Directory Security Audit Script

.DESCRIPTION
    Queries Active Directory for common security misconfigurations and account
    hygiene issues. Generates a color-coded HTML report and CSV exports suitable
    for security reviews, compliance audits, and remediation tracking.

    Checks performed:
      - Inactive user accounts
      - Locked-out accounts
      - Accounts with password never expires
      - Accounts with password not required
      - Stale passwords
      - Enabled accounts that have never logged in
      - Privileged group membership (with recursive expansion)
      - Inactive computer accounts
      - Operating system version breakdown (flags end-of-life OS)

    AUTHORIZED USE ONLY. This script performs read-only queries against Active
    Directory. You must have documented authorization from your organization
    before running any audit tool. Unauthorized use against systems you do not
    own or have permission to audit may violate the Computer Fraud and Abuse Act
    (CFAA) or equivalent laws in your jurisdiction. The author assumes no
    liability for misuse.

.PARAMETER Domain
    Target AD domain FQDN. Defaults to the current user's domain ($env:USERDNSDOMAIN).

.PARAMETER SearchBase
    Optional OU DistinguishedName to scope the audit (e.g. "OU=Users,DC=corp,DC=local").
    Leave blank to audit the full domain.

.PARAMETER InactiveUserDays
    Days since last logon before a user account is considered inactive. Default: 90.

.PARAMETER InactiveComputerDays
    Days since last logon before a computer account is considered inactive. Default: 90.

.PARAMETER StalePasswordDays
    Days since password was last set before it is considered stale. Default: 90.

.PARAMETER OutputPath
    Directory to write the HTML report and CSV files. Auto-timestamped if not specified.

.PARAMETER ReportFileName
    Filename for the HTML report. Default: AD_Audit_Report.html.

.PARAMETER HtmlOnly
    Skip CSV exports and generate the HTML report only.

.PARAMETER OpenReport
    Open the HTML report in the default browser when the audit completes.

.PARAMETER SkipAudit
    One or more audit module names to skip. Tab-completable.
    Valid values: InactiveUsers, LockedAccounts, PasswordNeverExpires,
                  PasswordNotRequired, StalePasswords, NeverLoggedIn,
                  PrivilegedGroups, InactiveComputers, OSBreakdown

.PARAMETER AdditionalPrivilegedGroups
    Extra group names (beyond built-in defaults) to include in the privileged
    group membership audit.

.PARAMETER Credential
    Alternate PSCredential for AD queries. Uses the current session if omitted.

.EXAMPLE
    .\ad_auditor.ps1
    Full audit against the current domain with default thresholds.

.EXAMPLE
    .\ad_auditor.ps1 -InactiveUserDays 60 -StalePasswordDays 60 -OpenReport
    Audit with 60-day thresholds; opens the report automatically when done.

.EXAMPLE
    .\ad_auditor.ps1 -SearchBase "OU=Employees,DC=corp,DC=local" -HtmlOnly
    Scope audit to a specific OU and skip CSV generation.

.EXAMPLE
    .\ad_auditor.ps1 -SkipAudit InactiveComputers, OSBreakdown
    Run all checks except computer-related audits.

.NOTES
    Requires : ActiveDirectory PowerShell module (RSAT)
               Install-WindowsFeature RSAT-AD-PowerShell  (Server)
               Add-WindowsCapability -Online -Name Rsat.ActiveDirectory*  (Win10/11)
    Permissions : Domain Users + Read on AD objects is sufficient for all checks.
    Tested on   : Windows Server 2016 / 2019 / 2022, Windows 10 / 11 with RSAT
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(HelpMessage = "Target AD domain FQDN. Defaults to current user domain.")]
    [string]$Domain = $env:USERDNSDOMAIN,

    [Parameter(HelpMessage = "OU DistinguishedName to scope the audit. Leave blank for full domain.")]
    [string]$SearchBase,

    [Parameter(HelpMessage = "Days since last logon before a user is considered inactive.")]
    [int]$InactiveUserDays = 90,

    [Parameter(HelpMessage = "Days since last logon before a computer is considered inactive.")]
    [int]$InactiveComputerDays = 90,

    [Parameter(HelpMessage = "Days since password was last set before it is considered stale.")]
    [int]$StalePasswordDays = 90,

    [Parameter(HelpMessage = "Directory to write reports. Auto-timestamped if not specified.")]
    [string]$OutputPath = ".\ADReport_$(Get-Date -Format 'yyyyMMdd_HHmmss')",

    [Parameter(HelpMessage = "HTML report filename.")]
    [string]$ReportFileName = "AD_Audit_Report.html",

    [Parameter(HelpMessage = "Generate HTML report only; skip CSV exports.")]
    [switch]$HtmlOnly,

    [Parameter(HelpMessage = "Open the HTML report in the default browser when complete.")]
    [switch]$OpenReport,

    [Parameter(HelpMessage = "Audit module(s) to skip.")]
    [ValidateSet(
        "InactiveUsers", "LockedAccounts", "PasswordNeverExpires",
        "PasswordNotRequired", "StalePasswords", "NeverLoggedIn",
        "PrivilegedGroups", "InactiveComputers", "OSBreakdown"
    )]
    [string[]]$SkipAudit = @(),

    [Parameter(HelpMessage = "Additional group names to include in privileged group audit.")]
    [string[]]$AdditionalPrivilegedGroups = @(),

    [Parameter(HelpMessage = "Alternate credentials for AD queries.")]
    [System.Management.Automation.PSCredential]$Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$RunTime = Get-Date
Add-Type -AssemblyName System.Web

# ─── Helpers ───────────────────────────────────────────────────────────────────

function Write-AuditLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR", "SUCCESS")][string]$Level = "INFO"
    )
    $ts = Get-Date -Format "HH:mm:ss"
    $colors = @{
        INFO    = "Cyan"
        WARN    = "Yellow"
        ERROR   = "Red"
        SUCCESS = "Green"
    }
    Write-Host "  [$Level] $ts  $Message" -ForegroundColor $colors[$Level]
}

function Get-ADQueryParams {
    $params = @{ ErrorAction = "Stop" }
    if ($Domain)     { $params["Server"]     = $Domain }
    if ($SearchBase) { $params["SearchBase"] = $SearchBase }
    if ($Credential) { $params["Credential"] = $Credential }
    return $params
}

function Export-AuditCSV {
    param(
        [object[]]$Data,
        [string]$FileName,
        [string]$BasePath
    )
    if (-not $Data -or $Data.Count -eq 0) { return }
    $path = Join-Path $BasePath $FileName
    try {
        $Data | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
        Write-AuditLog "CSV exported: $FileName" -Level INFO
    } catch {
        Write-AuditLog "Failed to export CSV '$FileName': $_" -Level WARN
    }
}

function New-AuditResult {
    param(
        [string]$SectionTitle,
        [string]$Description,
        [string]$Recommendation,
        [string]$Severity,
        [object[]]$Data,
        [string]$Error = $null
    )
    [PSCustomObject]@{
        SectionTitle   = $SectionTitle
        Description    = $Description
        Recommendation = $Recommendation
        Severity       = $Severity
        Data           = if ($Data) { $Data } else { @() }
        Count          = if ($Data) { $Data.Count } else { 0 }
        Error          = $Error
    }
}

# ─── Prerequisites ─────────────────────────────────────────────────────────────

function Test-Prerequisites {
    Write-AuditLog "Checking prerequisites..." -Level INFO

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        Write-AuditLog "ActiveDirectory module not found." -Level ERROR
        Write-Host ""
        Write-Host "  Install it with one of the following:" -ForegroundColor Yellow
        Write-Host "    Windows Server : Install-WindowsFeature RSAT-AD-PowerShell" -ForegroundColor Yellow
        Write-Host "    Windows 10/11  : Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" -ForegroundColor Yellow
        return $false
    }

    try {
        $qp = Get-ADQueryParams
        $null = Get-ADDomain @qp
        Write-AuditLog "Connected to domain: $Domain" -Level SUCCESS
        return $true
    } catch [Microsoft.ActiveDirectory.Management.ADServerDownException] {
        Write-AuditLog "Cannot reach AD server for domain '$Domain'." -Level ERROR
        return $false
    } catch [System.UnauthorizedAccessException] {
        Write-AuditLog "Access denied connecting to domain '$Domain'." -Level ERROR
        return $false
    } catch {
        Write-AuditLog "Failed to connect to AD: $_" -Level ERROR
        return $false
    }
}

# ─── Audit Functions ───────────────────────────────────────────────────────────

function Get-InactiveUsers {
    Write-AuditLog "Auditing inactive user accounts (threshold: $InactiveUserDays days)..." -Level INFO
    try {
        $cutoff = (Get-Date).AddDays(-$InactiveUserDays)
        $qp = Get-ADQueryParams
        $users = Get-ADUser @qp -Filter {
            Enabled -eq $true -and LastLogonDate -lt $cutoff
        } -Properties LastLogonDate, PasswordLastSet, EmailAddress, Department, DistinguishedName |
        Select-Object SamAccountName, Name,
            @{N = "LastLogonDate"; E = { if ($_.LastLogonDate) { $_.LastLogonDate.ToString("yyyy-MM-dd") } else { "Never" } } },
            @{N = "DaysSinceLogon"; E = { if ($_.LastLogonDate) { [int]((Get-Date) - $_.LastLogonDate).TotalDays } else { "N/A" } } },
            @{N = "PasswordLastSet"; E = { if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString("yyyy-MM-dd") } else { "Never" } } },
            EmailAddress, Department, DistinguishedName |
        Sort-Object DaysSinceLogon -Descending

        $severity = if ($users.Count -gt 20) { "Critical" }
                    elseif ($users.Count -gt 10) { "High" }
                    elseif ($users.Count -gt 0)  { "Medium" }
                    else                          { "Low" }

        return New-AuditResult `
            -SectionTitle "Inactive User Accounts" `
            -Description "Enabled user accounts with no logon activity in the past $InactiveUserDays days. Note: LastLogonDate replicates every 9-14 days — results may be slightly more recent than shown." `
            -Recommendation "Disable or remove accounts unused for $InactiveUserDays+ days. Review with account owners before disabling service accounts." `
            -Severity $severity -Data $users
    } catch {
        Write-AuditLog "InactiveUsers audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Inactive User Accounts" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-LockedAccounts {
    Write-AuditLog "Auditing locked-out accounts..." -Level INFO
    try {
        $qp = Get-ADQueryParams
        $locked = Get-ADUser @qp -Filter {
            LockedOut -eq $true
        } -Properties LockedOut, LockoutTime, BadLogonCount, BadPasswordTime, DistinguishedName |
        Select-Object SamAccountName, Name,
            @{N = "LockoutTime"; E = { if ($_.LockoutTime) { $_.LockoutTime.ToString("yyyy-MM-dd HH:mm") } else { "Unknown" } } },
            BadLogonCount,
            @{N = "BadPasswordTime"; E = { if ($_.BadPasswordTime) { $_.BadPasswordTime.ToString("yyyy-MM-dd HH:mm") } else { "N/A" } } },
            DistinguishedName |
        Sort-Object BadLogonCount -Descending

        $severity = if ($locked.Count -gt 0) { "High" } else { "Low" }

        return New-AuditResult `
            -SectionTitle "Locked-Out Accounts" `
            -Description "User accounts currently locked out. Multiple lockouts may indicate a brute-force attempt, a misconfigured service, or an expired password on a scheduled task." `
            -Recommendation "Investigate the source of lockouts using Security Event ID 4740. Unlock accounts after root cause is identified." `
            -Severity $severity -Data $locked
    } catch {
        Write-AuditLog "LockedAccounts audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Locked-Out Accounts" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-PasswordNeverExpires {
    Write-AuditLog "Auditing accounts with Password Never Expires..." -Level INFO
    try {
        $qp = Get-ADQueryParams
        $accounts = Get-ADUser @qp -Filter {
            Enabled -eq $true -and PasswordNeverExpires -eq $true
        } -Properties PasswordNeverExpires, PasswordLastSet, LastLogonDate, Description, DistinguishedName |
        Select-Object SamAccountName, Name,
            @{N = "PasswordLastSet"; E = { if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString("yyyy-MM-dd") } else { "Never" } } },
            @{N = "LastLogonDate"; E = { if ($_.LastLogonDate) { $_.LastLogonDate.ToString("yyyy-MM-dd") } else { "Never" } } },
            Description, DistinguishedName |
        Sort-Object PasswordLastSet

        $severity = if ($accounts.Count -gt 20) { "Critical" }
                    elseif ($accounts.Count -gt 0) { "High" }
                    else                            { "Low" }

        return New-AuditResult `
            -SectionTitle "Password Never Expires" `
            -Description "Enabled accounts with the 'Password Never Expires' flag set. These accounts bypass the domain password policy and are a common compliance finding." `
            -Recommendation "Remove the flag unless the account is a documented service account with a technical dependency. Service accounts should use Managed Service Accounts (MSA/gMSA) instead." `
            -Severity $severity -Data $accounts
    } catch {
        Write-AuditLog "PasswordNeverExpires audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Password Never Expires" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-PasswordNotRequired {
    Write-AuditLog "Auditing accounts with Password Not Required..." -Level INFO
    try {
        $qp = Get-ADQueryParams
        $accounts = Get-ADUser @qp -Filter {
            PasswordNotRequired -eq $true
        } -Properties PasswordNotRequired, Enabled, LastLogonDate, DistinguishedName |
        Select-Object SamAccountName, Name, Enabled,
            @{N = "LastLogonDate"; E = { if ($_.LastLogonDate) { $_.LastLogonDate.ToString("yyyy-MM-dd") } else { "Never" } } },
            DistinguishedName

        $severity = if ($accounts.Count -gt 0) { "Critical" } else { "Low" }

        return New-AuditResult `
            -SectionTitle "Password Not Required" `
            -Description "Accounts where the PasswordNotRequired attribute is set. These accounts can authenticate with an empty password — a critical security misconfiguration." `
            -Recommendation "Immediately clear the PasswordNotRequired flag on all accounts. Investigate whether any accounts have been exploited." `
            -Severity $severity -Data $accounts
    } catch {
        Write-AuditLog "PasswordNotRequired audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Password Not Required" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-StalePasswords {
    Write-AuditLog "Auditing stale passwords (threshold: $StalePasswordDays days)..." -Level INFO
    try {
        $cutoff = (Get-Date).AddDays(-$StalePasswordDays)
        $qp = Get-ADQueryParams
        $accounts = Get-ADUser @qp -Filter {
            Enabled -eq $true -and PasswordNeverExpires -eq $false -and PasswordLastSet -lt $cutoff
        } -Properties PasswordLastSet, LastLogonDate, DistinguishedName |
        Select-Object SamAccountName, Name,
            @{N = "PasswordLastSet"; E = { if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString("yyyy-MM-dd") } else { "Never" } } },
            @{N = "DaysSinceChange"; E = { if ($_.PasswordLastSet) { [int]((Get-Date) - $_.PasswordLastSet).TotalDays } else { "N/A" } } },
            @{N = "LastLogonDate"; E = { if ($_.LastLogonDate) { $_.LastLogonDate.ToString("yyyy-MM-dd") } else { "Never" } } },
            DistinguishedName |
        Sort-Object DaysSinceChange -Descending

        $severity = if ($accounts.Count -gt 50) { "Critical" }
                    elseif ($accounts.Count -gt 20) { "High" }
                    elseif ($accounts.Count -gt 5)  { "Medium" }
                    else                             { "Low" }

        return New-AuditResult `
            -SectionTitle "Stale Passwords" `
            -Description "Enabled accounts (excluding Password Never Expires) whose password has not changed in $StalePasswordDays+ days. Excludes accounts reported under 'Password Never Expires'." `
            -Recommendation "Enforce password expiry via Group Policy. For accounts with stale passwords, force a reset at next logon." `
            -Severity $severity -Data $accounts
    } catch {
        Write-AuditLog "StalePasswords audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Stale Passwords" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-NeverLoggedInAccounts {
    Write-AuditLog "Auditing enabled accounts that have never logged in..." -Level INFO
    try {
        $staleCutoff = (Get-Date).AddDays(-30)
        $qp = Get-ADQueryParams
        $accounts = Get-ADUser @qp -Filter {
            Enabled -eq $true -and LastLogonDate -notlike "*"
        } -Properties LastLogonDate, WhenCreated, Description, DistinguishedName |
        Select-Object SamAccountName, Name,
            @{N = "WhenCreated"; E = { $_.WhenCreated.ToString("yyyy-MM-dd") } },
            @{N = "DaysSinceCreation"; E = { [int]((Get-Date) - $_.WhenCreated).TotalDays } },
            Description, DistinguishedName |
        Sort-Object DaysSinceCreation -Descending

        # Only flag accounts older than 30 days as high concern
        $stale = $accounts | Where-Object { $_.DaysSinceCreation -gt 30 }

        $severity = if ($stale.Count -gt 20) { "High" }
                    elseif ($stale.Count -gt 5) { "Medium" }
                    elseif ($stale.Count -gt 0) { "Low" }
                    else                         { "Low" }

        return New-AuditResult `
            -SectionTitle "Never Logged In (Enabled)" `
            -Description "Enabled user accounts that have never authenticated. Accounts created more than 30 days ago with no logon are flagged as stale provisioning — they may be orphaned, test, or forgotten accounts." `
            -Recommendation "Confirm with account owners whether these accounts are needed. Disable or delete accounts with no legitimate purpose." `
            -Severity $severity -Data $accounts
    } catch {
        Write-AuditLog "NeverLoggedIn audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Never Logged In (Enabled)" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-PrivilegedGroupMembership {
    Write-AuditLog "Auditing privileged group membership..." -Level INFO
    try {
        $defaultGroups = @(
            "Domain Admins",
            "Administrators",
            "Account Operators",
            "Backup Operators",
            "Print Operators",
            "Server Operators"
        )

        # Enterprise/Schema Admins only exist in forest root — query there explicitly
        $forestRootGroups = @("Enterprise Admins", "Schema Admins")
        $allGroups = $defaultGroups + $AdditionalPrivilegedGroups

        $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
        $qp = Get-ADQueryParams

        foreach ($grp in $allGroups) {
            try {
                $members = Get-ADGroupMember -Identity $grp @qp -Recursive -ErrorAction Stop
                foreach ($m in $members) {
                    $details = @{ Enabled = "N/A"; PasswordLastSet = "N/A"; LastLogonDate = "N/A" }
                    if ($m.objectClass -eq "user") {
                        try {
                            $u = Get-ADUser -Identity $m.SamAccountName @qp -Properties Enabled, PasswordLastSet, LastLogonDate -ErrorAction Stop
                            $details = @{
                                Enabled         = $u.Enabled
                                PasswordLastSet = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString("yyyy-MM-dd") } else { "Never" }
                                LastLogonDate   = if ($u.LastLogonDate) { $u.LastLogonDate.ToString("yyyy-MM-dd") } else { "Never" }
                            }
                        } catch { }
                    }
                    $rows.Add([PSCustomObject]@{
                        GroupName       = $grp
                        MemberName      = $m.Name
                        SamAccountName  = $m.SamAccountName
                        ObjectClass     = $m.objectClass
                        Enabled         = $details.Enabled
                        PasswordLastSet = $details.PasswordLastSet
                        LastLogonDate   = $details.LastLogonDate
                        DistinguishedName = $m.DistinguishedName
                    })
                }
            } catch [Microsoft.ActiveDirectory.Management.ADException] {
                Write-AuditLog "Group '$grp' not found or inaccessible — skipping." -Level WARN
            } catch {
                Write-AuditLog "Error enumerating group '$grp': $_" -Level WARN
            }
        }

        # Query forest root groups separately
        try {
            $forestRoot = (Get-ADForest @qp -ErrorAction Stop).RootDomain
            $forestQp = $qp.Clone()
            $forestQp["Server"] = $forestRoot
            foreach ($grp in $forestRootGroups) {
                try {
                    $members = Get-ADGroupMember -Identity $grp @forestQp -Recursive -ErrorAction Stop
                    foreach ($m in $members) {
                        $rows.Add([PSCustomObject]@{
                            GroupName         = $grp
                            MemberName        = $m.Name
                            SamAccountName    = $m.SamAccountName
                            ObjectClass       = $m.objectClass
                            Enabled           = "See forest root"
                            PasswordLastSet   = "See forest root"
                            LastLogonDate     = "See forest root"
                            DistinguishedName = $m.DistinguishedName
                        })
                    }
                } catch {
                    Write-AuditLog "Group '$grp' inaccessible in forest root — skipping." -Level WARN
                }
            }
        } catch {
            Write-AuditLog "Could not resolve forest root — skipping Enterprise/Schema Admin checks." -Level WARN
        }

        $daCount = ($rows | Where-Object { $_.GroupName -eq "Domain Admins" }).Count
        $severity = if ($daCount -gt 10) { "Critical" }
                    elseif ($daCount -gt 5 -or $rows.Count -gt 20) { "High" }
                    elseif ($rows.Count -gt 0) { "Medium" }
                    else                        { "Low" }

        return New-AuditResult `
            -SectionTitle "Privileged Group Membership" `
            -Description "Members of high-privilege groups (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, and others). Membership is recursively expanded to catch nested groups." `
            -Recommendation "Apply least-privilege. Domain Admins should have fewer than 5 members. Use dedicated admin accounts (not day-to-day accounts) for privileged access. Review disabled or stale members for removal." `
            -Severity $severity -Data $rows.ToArray()
    } catch {
        Write-AuditLog "PrivilegedGroups audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Privileged Group Membership" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-InactiveComputers {
    Write-AuditLog "Auditing inactive computer accounts (threshold: $InactiveComputerDays days)..." -Level INFO
    try {
        $cutoff = (Get-Date).AddDays(-$InactiveComputerDays)
        $qp = Get-ADQueryParams
        $computers = Get-ADComputer @qp -Filter {
            Enabled -eq $true -and LastLogonDate -lt $cutoff
        } -Properties LastLogonDate, OperatingSystem, IPv4Address, DistinguishedName |
        Select-Object Name, OperatingSystem,
            @{N = "LastLogonDate"; E = { if ($_.LastLogonDate) { $_.LastLogonDate.ToString("yyyy-MM-dd") } else { "Never" } } },
            @{N = "DaysSinceLogon"; E = { if ($_.LastLogonDate) { [int]((Get-Date) - $_.LastLogonDate).TotalDays } else { "N/A" } } },
            IPv4Address, DistinguishedName |
        Sort-Object DaysSinceLogon -Descending

        $severity = if ($computers.Count -gt 50) { "Critical" }
                    elseif ($computers.Count -gt 20) { "High" }
                    elseif ($computers.Count -gt 5)  { "Medium" }
                    else                              { "Low" }

        return New-AuditResult `
            -SectionTitle "Inactive Computer Accounts" `
            -Description "Enabled computer accounts with no logon activity in the past $InactiveComputerDays days. Stale computer objects can be leveraged for lateral movement and inflate your attack surface." `
            -Recommendation "Verify whether the machine is decommissioned. Disable the computer account and move to a Disabled OU for a 30-day grace period before deletion." `
            -Severity $severity -Data $computers
    } catch {
        Write-AuditLog "InactiveComputers audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Inactive Computer Accounts" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

function Get-OSVersionBreakdown {
    Write-AuditLog "Auditing operating system versions..." -Level INFO
    try {
        $eolPatterns = @(
            "Windows XP", "Windows Vista", "Windows 7",
            "Windows Server 2003", "Windows Server 2008", "Windows Server 2012"
        )

        $qp = Get-ADQueryParams
        $computers = Get-ADComputer @qp -Filter { Enabled -eq $true } `
            -Properties OperatingSystem, OperatingSystemVersion, LastLogonDate

        $summary = $computers |
            Group-Object OperatingSystem, OperatingSystemVersion |
            ForEach-Object {
                $os = $_.Group[0].OperatingSystem
                $isEOL = $false
                foreach ($p in $eolPatterns) {
                    if ($os -like "*$p*") { $isEOL = $true; break }
                }
                [PSCustomObject]@{
                    OperatingSystem        = $os
                    OperatingSystemVersion = $_.Group[0].OperatingSystemVersion
                    Count                  = $_.Count
                    EndOfLife              = $isEOL
                    Severity               = if ($isEOL) { "Critical" } else { "Info" }
                }
            } | Sort-Object Count -Descending

        $eolCount = ($summary | Where-Object { $_.EndOfLife }).Count
        $severity = if ($eolCount -gt 0) { "Critical" } else { "Low" }

        return New-AuditResult `
            -SectionTitle "Operating System Breakdown" `
            -Description "Distribution of operating systems across enabled computer accounts. End-of-life (EOL) operating systems no longer receive security patches and present unmitigated vulnerability exposure." `
            -Recommendation "Prioritize upgrading or decommissioning any EOL operating systems. EOL systems should be isolated from the network until upgraded." `
            -Severity $severity -Data $summary
    } catch {
        Write-AuditLog "OSBreakdown audit error: $_" -Level WARN
        return New-AuditResult -SectionTitle "Operating System Breakdown" -Description "" -Recommendation "" -Severity "Info" -Data @() -Error $_.Exception.Message
    }
}

# ─── Scoring ───────────────────────────────────────────────────────────────────

function Invoke-AuditScoring {
    param([hashtable]$Results)

    $score = 100
    $breakdown = [System.Collections.Generic.List[PSCustomObject]]::new()

    function Add-Deduction {
        param([string]$Section, [int]$Points, [string]$Reason)
        $script:score -= $Points
        $breakdown.Add([PSCustomObject]@{
            Section   = $Section
            Deduction = $Points
            Reason    = $Reason
        })
    }

    # PasswordNotRequired — hardest penalty
    if ($Results.ContainsKey("PasswordNotRequired")) {
        $r = $Results["PasswordNotRequired"]
        if ($r.Count -gt 0) { Add-Deduction "Password Not Required" 25 "$($r.Count) account(s) can authenticate with empty password" }
    }

    # PasswordNeverExpires
    if ($Results.ContainsKey("PasswordNeverExpires")) {
        $r = $Results["PasswordNeverExpires"]
        if ($r.Count -gt 20) { Add-Deduction "Password Never Expires" 15 "$($r.Count) accounts bypass password policy" }
        elseif ($r.Count -gt 0) { Add-Deduction "Password Never Expires" 8 "$($r.Count) accounts bypass password policy" }
    }

    # InactiveUsers
    if ($Results.ContainsKey("InactiveUsers")) {
        $r = $Results["InactiveUsers"]
        if ($r.Count -gt 50) { Add-Deduction "Inactive Users" 15 "$($r.Count) inactive user accounts" }
        elseif ($r.Count -gt 20) { Add-Deduction "Inactive Users" 10 "$($r.Count) inactive user accounts" }
        elseif ($r.Count -gt 5) { Add-Deduction "Inactive Users" 5 "$($r.Count) inactive user accounts" }
    }

    # StalePasswords
    if ($Results.ContainsKey("StalePasswords")) {
        $r = $Results["StalePasswords"]
        if ($r.Count -gt 50) { Add-Deduction "Stale Passwords" 12 "$($r.Count) accounts with stale passwords" }
        elseif ($r.Count -gt 20) { Add-Deduction "Stale Passwords" 8 "$($r.Count) accounts with stale passwords" }
        elseif ($r.Count -gt 5) { Add-Deduction "Stale Passwords" 4 "$($r.Count) accounts with stale passwords" }
    }

    # LockedAccounts
    if ($Results.ContainsKey("LockedAccounts")) {
        $r = $Results["LockedAccounts"]
        if ($r.Count -gt 0) { Add-Deduction "Locked Accounts" 5 "$($r.Count) currently locked account(s)" }
    }

    # NeverLoggedIn
    if ($Results.ContainsKey("NeverLoggedIn")) {
        $r = $Results["NeverLoggedIn"]
        if ($r.Count -gt 20) { Add-Deduction "Never Logged In" 8 "$($r.Count) orphaned enabled accounts" }
        elseif ($r.Count -gt 5) { Add-Deduction "Never Logged In" 4 "$($r.Count) orphaned enabled accounts" }
    }

    # PrivilegedGroups
    if ($Results.ContainsKey("PrivilegedGroups")) {
        $r = $Results["PrivilegedGroups"]
        $daCount = ($r.Data | Where-Object { $_.GroupName -eq "Domain Admins" }).Count
        if ($daCount -gt 10) { Add-Deduction "Privileged Groups" 15 "Domain Admins has $daCount members" }
        elseif ($daCount -gt 5) { Add-Deduction "Privileged Groups" 10 "Domain Admins has $daCount members" }
    }

    # InactiveComputers
    if ($Results.ContainsKey("InactiveComputers")) {
        $r = $Results["InactiveComputers"]
        if ($r.Count -gt 50) { Add-Deduction "Inactive Computers" 10 "$($r.Count) stale computer accounts" }
        elseif ($r.Count -gt 20) { Add-Deduction "Inactive Computers" 6 "$($r.Count) stale computer accounts" }
    }

    # EOL OS
    if ($Results.ContainsKey("OSBreakdown")) {
        $r = $Results["OSBreakdown"]
        $eol = $r.Data | Where-Object { $_.EndOfLife }
        if ($eol) { Add-Deduction "OS Breakdown" 15 "End-of-life operating systems detected" }
    }

    $score = [Math]::Max(0, [Math]::Min(100, $score))
    $grade = if ($score -ge 90) { "A" }
             elseif ($score -ge 75) { "B" }
             elseif ($score -ge 60) { "C" }
             elseif ($score -ge 40) { "D" }
             else                    { "F" }
    $color = if ($score -ge 90) { "#15803d" }
             elseif ($score -ge 75) { "#4d7c0f" }
             elseif ($score -ge 60) { "#a16207" }
             elseif ($score -ge 40) { "#c2410c" }
             else                    { "#b91c1c" }

    return [PSCustomObject]@{
        Score     = $score
        Grade     = $grade
        Color     = $color
        Breakdown = $breakdown.ToArray()
    }
}

# ─── HTML Report ───────────────────────────────────────────────────────────────

function Get-HtmlStyle {
    return @"
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: #f8fafc; color: #1e293b; font-size: 14px; }
  a { color: #2563eb; }
  /* Header */
  .page-header { background: #1e293b; color: #f8fafc; padding: 24px 32px; }
  .page-header h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.3px; }
  .page-header .meta { margin-top: 6px; font-size: 12px; color: #94a3b8; }
  /* Dashboard */
  .dashboard { display: flex; gap: 16px; padding: 24px 32px; flex-wrap: wrap; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px;
          padding: 16px 20px; min-width: 140px; flex: 1; }
  .card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px;
                 color: #64748b; font-weight: 600; }
  .card .value { font-size: 32px; font-weight: 700; margin-top: 4px; }
  .card .sub   { font-size: 12px; color: #64748b; margin-top: 2px; }
  /* Sections */
  .content { padding: 0 32px 32px; }
  details { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px;
            margin-bottom: 16px; overflow: hidden; }
  summary { padding: 14px 18px; cursor: pointer; display: flex;
            align-items: center; gap: 10px; user-select: none;
            font-weight: 600; font-size: 14px; list-style: none; }
  summary::-webkit-details-marker { display: none; }
  summary::before { content: "▶"; font-size: 10px; color: #94a3b8;
                    transition: transform 0.2s; }
  details[open] summary::before { transform: rotate(90deg); }
  .section-body { padding: 0 18px 18px; }
  .section-desc { font-size: 13px; color: #475569; margin-bottom: 6px; }
  .section-rec  { font-size: 12px; color: #64748b; margin-bottom: 14px;
                  padding: 8px 12px; background: #f1f5f9; border-radius: 4px;
                  border-left: 3px solid #94a3b8; }
  /* Table */
  .table-wrap { max-height: 420px; overflow-y: auto; border: 1px solid #e2e8f0;
                border-radius: 6px; }
  table { width: 100%; border-collapse: collapse; }
  thead tr { background: #f1f5f9; position: sticky; top: 0; z-index: 1; }
  th { padding: 8px 12px; text-align: left; font-size: 12px; font-weight: 600;
       color: #475569; white-space: nowrap; }
  td { padding: 7px 12px; font-size: 12px; border-top: 1px solid #f1f5f9;
       word-break: break-word; }
  tr:nth-child(even) td { background: #f8fafc; }
  /* Badges */
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px;
           font-size: 11px; font-weight: 600; text-transform: uppercase; }
  .badge-critical { background: #fee2e2; color: #b91c1c; }
  .badge-high     { background: #ffedd5; color: #c2410c; }
  .badge-medium   { background: #fef9c3; color: #a16207; }
  .badge-low      { background: #dcfce7; color: #15803d; }
  .badge-info     { background: #dbeafe; color: #1d4ed8; }
  .badge-pass     { background: #dcfce7; color: #15803d; }
  .badge-eol      { background: #fee2e2; color: #b91c1c; }
  /* Pass / error banners */
  .pass-banner  { padding: 10px 14px; background: #dcfce7; color: #15803d;
                  border-radius: 4px; font-size: 13px; font-weight: 500; }
  .error-banner { padding: 10px 14px; background: #fef9c3; color: #a16207;
                  border-radius: 4px; font-size: 13px; }
  /* Score breakdown table */
  .breakdown-table td, .breakdown-table th { font-size: 12px; }
  /* Footer */
  footer { padding: 16px 32px; font-size: 11px; color: #94a3b8;
           border-top: 1px solid #e2e8f0; text-align: center; }
</style>
"@
}

function Get-SeverityBadge {
    param([string]$Severity)
    $class = "badge-" + $Severity.ToLower()
    return "<span class='badge $class'>$Severity</span>"
}

function Get-HtmlTable {
    param([object[]]$Data)
    if (-not $Data -or $Data.Count -eq 0) { return "" }
    $props = $Data[0].PSObject.Properties.Name
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append("<div class='table-wrap'><table><thead><tr>")
    foreach ($p in $props) { $null = $sb.Append("<th>$p</th>") }
    $null = $sb.Append("</tr></thead><tbody>")
    foreach ($row in $Data) {
        $null = $sb.Append("<tr>")
        foreach ($p in $props) {
            $val = $row.$p
            if ($p -eq "EndOfLife" -and $val -eq $true) {
                $null = $sb.Append("<td><span class='badge badge-eol'>YES</span></td>")
            } elseif ($p -eq "Severity") {
                $null = $sb.Append("<td>$(Get-SeverityBadge $val)</td>")
            } elseif ($p -eq "Enabled" -and $val -eq $false) {
                $null = $sb.Append("<td><span style='color:#94a3b8'>Disabled</span></td>")
            } else {
                $escaped = [System.Web.HttpUtility]::HtmlEncode("$val")
                $null = $sb.Append("<td>$escaped</td>")
            }
        }
        $null = $sb.Append("</tr>")
    }
    $null = $sb.Append("</tbody></table></div>")
    return $sb.ToString()
}

function Get-HtmlSection {
    param([PSCustomObject]$Result, [bool]$OpenByDefault = $false)
    $badge = Get-SeverityBadge $Result.Severity
    $openAttr = if ($OpenByDefault) { " open" } else { "" }
    $countLabel = if ($Result.Count -gt 0) { "($($Result.Count) found)" } else { "" }

    $body = if ($Result.Error) {
        "<div class='error-banner'>Audit skipped — $($Result.Error)</div>"
    } elseif ($Result.Count -eq 0) {
        "<div class='pass-banner'>No issues found — this check passed.</div>"
    } else {
        $desc = if ($Result.Description) { "<p class='section-desc'>$($Result.Description)</p>" } else { "" }
        $rec  = if ($Result.Recommendation) { "<div class='section-rec'><strong>Recommendation:</strong> $($Result.Recommendation)</div>" } else { "" }
        "$desc$rec$(Get-HtmlTable $Result.Data)"
    }

    return @"
<details$openAttr>
  <summary>$($Result.SectionTitle) &nbsp; $badge &nbsp; <span style='color:#64748b;font-weight:400;font-size:12px'>$countLabel</span></summary>
  <div class='section-body'>$body</div>
</details>
"@
}

function New-HTMLReport {
    param(
        [hashtable]$AuditResults,
        [PSCustomObject]$Score,
        [string]$Domain,
        [datetime]$RunTime,
        [string]$RunBy
    )

    $style     = Get-HtmlStyle
    $runStr    = $RunTime.ToString("yyyy-MM-dd HH:mm")
    $scoreColor = $Score.Color

    # Severity counts
    $critical = ($AuditResults.Values | Where-Object { $_.Severity -eq "Critical" -and $_.Count -gt 0 }).Count
    $high     = ($AuditResults.Values | Where-Object { $_.Severity -eq "High"     -and $_.Count -gt 0 }).Count
    $medium   = ($AuditResults.Values | Where-Object { $_.Severity -eq "Medium"   -and $_.Count -gt 0 }).Count
    $passed   = ($AuditResults.Values | Where-Object { $_.Count -eq 0 -and -not $_.Error }).Count

    # Score breakdown table
    $breakdownRows = ($Score.Breakdown | ForEach-Object {
        "<tr><td>$($_.Section)</td><td style='color:#b91c1c;font-weight:600'>-$($_.Deduction)</td><td>$($_.Reason)</td></tr>"
    }) -join ""

    if (-not $breakdownRows) {
        $breakdownRows = "<tr><td colspan='3' style='color:#15803d'>No deductions — perfect score!</td></tr>"
    }

    # Sections HTML
    $sectionsHtml = ""
    $order = @(
        "PasswordNotRequired", "PasswordNeverExpires", "LockedAccounts",
        "InactiveUsers", "StalePasswords", "NeverLoggedIn",
        "PrivilegedGroups", "InactiveComputers", "OSBreakdown"
    )
    foreach ($key in $order) {
        if ($AuditResults.ContainsKey($key)) {
            $openDefault = $AuditResults[$key].Severity -in @("Critical", "High") -and $AuditResults[$key].Count -gt 0
            $sectionsHtml += Get-HtmlSection -Result $AuditResults[$key] -OpenByDefault $openDefault
        }
    }

    # Assemble full HTML — no external dependencies
    return @"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AD Security Audit — $Domain</title>
  $style
</head>
<body>

<div class="page-header">
  <h1>Active Directory Security Audit Report</h1>
  <div class="meta">Domain: <strong>$Domain</strong> &nbsp;|&nbsp; Generated: $runStr &nbsp;|&nbsp; Run by: $RunBy</div>
</div>

<div class="dashboard">
  <div class="card">
    <div class="label">Health Score</div>
    <div class="value" style="color:$scoreColor">$($Score.Score)</div>
    <div class="sub">Grade: $($Score.Grade) / 100</div>
  </div>
  <div class="card">
    <div class="label">Critical Sections</div>
    <div class="value" style="color:#b91c1c">$critical</div>
    <div class="sub">require immediate action</div>
  </div>
  <div class="card">
    <div class="label">High Sections</div>
    <div class="value" style="color:#c2410c">$high</div>
    <div class="sub">require attention</div>
  </div>
  <div class="card">
    <div class="label">Medium Sections</div>
    <div class="value" style="color:#a16207">$medium</div>
    <div class="sub">should be reviewed</div>
  </div>
  <div class="card">
    <div class="label">Checks Passed</div>
    <div class="value" style="color:#15803d">$passed</div>
    <div class="sub">no issues found</div>
  </div>
</div>

<div class="content">

<details>
  <summary>Score Breakdown</summary>
  <div class="section-body">
    <div class="table-wrap">
      <table class="breakdown-table">
        <thead><tr><th>Section</th><th>Deduction</th><th>Reason</th></tr></thead>
        <tbody>$breakdownRows</tbody>
      </table>
    </div>
  </div>
</details>

$sectionsHtml

</div>

<footer>
  Generated by ad_auditor.ps1 &nbsp;|&nbsp;
  Authorized use only — run only on systems you own or have explicit permission to audit &nbsp;|&nbsp;
  Thresholds: Inactive=$InactiveUserDays days, Stale Passwords=$StalePasswordDays days, Inactive Computers=$InactiveComputerDays days
</footer>

</body>
</html>
"@
}

# ─── Main Orchestrator ─────────────────────────────────────────────────────────

function Invoke-ADAudit {

    Write-Host ""
    Write-Host "  ==========================================" -ForegroundColor Cyan
    Write-Host "    Active Directory Security Auditor" -ForegroundColor Cyan
    Write-Host "  ==========================================" -ForegroundColor Cyan
    Write-Host "  For authorized use only." -ForegroundColor Yellow
    Write-Host ""

    # Prerequisites
    if (-not (Test-Prerequisites)) { exit 1 }

    # Output directory
    if ($PSCmdlet.ShouldProcess($OutputPath, "Create output directory")) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
    Write-AuditLog "Output directory: $OutputPath" -Level INFO
    Write-Host ""

    # Run audits
    $results = @{}
    $auditMap = [ordered]@{
        "InactiveUsers"        = { Get-InactiveUsers }
        "LockedAccounts"       = { Get-LockedAccounts }
        "PasswordNeverExpires" = { Get-PasswordNeverExpires }
        "PasswordNotRequired"  = { Get-PasswordNotRequired }
        "StalePasswords"       = { Get-StalePasswords }
        "NeverLoggedIn"        = { Get-NeverLoggedInAccounts }
        "PrivilegedGroups"     = { Get-PrivilegedGroupMembership }
        "InactiveComputers"    = { Get-InactiveComputers }
        "OSBreakdown"          = { Get-OSVersionBreakdown }
    }

    foreach ($key in $auditMap.Keys) {
        if ($SkipAudit -contains $key) {
            Write-AuditLog "Skipping: $key" -Level WARN
            continue
        }
        $results[$key] = & $auditMap[$key]
    }

    Write-Host ""
    Write-AuditLog "All audits complete. Generating reports..." -Level INFO

    # Scoring
    $score = Invoke-AuditScoring -Results $results

    # HTML report
    $runBy = "$env:USERDOMAIN\$env:USERNAME"
    $html  = New-HTMLReport -AuditResults $results -Score $score -Domain $Domain -RunTime $RunTime -RunBy $runBy
    $reportPath = Join-Path $OutputPath $ReportFileName
    [System.IO.File]::WriteAllText($reportPath, $html, [System.Text.Encoding]::UTF8)
    Write-AuditLog "HTML report: $reportPath" -Level SUCCESS

    # CSV exports
    if (-not $HtmlOnly) {
        $csvMap = @{
            "InactiveUsers"        = "InactiveUsers.csv"
            "LockedAccounts"       = "LockedAccounts.csv"
            "PasswordNeverExpires" = "PasswordNeverExpires.csv"
            "PasswordNotRequired"  = "PasswordNotRequired.csv"
            "StalePasswords"       = "StalePasswords.csv"
            "NeverLoggedIn"        = "NeverLoggedIn.csv"
            "PrivilegedGroups"     = "PrivilegedGroupMembership.csv"
            "InactiveComputers"    = "InactiveComputers.csv"
            "OSBreakdown"          = "OSBreakdown.csv"
        }
        foreach ($key in $csvMap.Keys) {
            if ($results.ContainsKey($key) -and $results[$key].Count -gt 0) {
                Export-AuditCSV -Data $results[$key].Data -FileName $csvMap[$key] -BasePath $OutputPath
            }
        }
    }

    # Console summary
    Write-Host ""
    Write-Host "  ==========================================" -ForegroundColor Cyan
    Write-Host "  Summary" -ForegroundColor Cyan
    Write-Host "  ==========================================" -ForegroundColor Cyan
    $scoreColor = if ($score.Score -ge 75) { "Green" } elseif ($score.Score -ge 50) { "Yellow" } else { "Red" }
    Write-Host ("  Health Score : {0}/100  (Grade {1})" -f $score.Score, $score.Grade) -ForegroundColor $scoreColor
    Write-Host ""
    foreach ($key in $auditMap.Keys) {
        if ($results.ContainsKey($key)) {
            $r = $results[$key]
            $col = switch ($r.Severity) {
                "Critical" { "Red" }
                "High"     { "DarkYellow" }
                "Medium"   { "Yellow" }
                default    { "Green" }
            }
            Write-Host ("  {0,-30} {1,4} found   [{2}]" -f $r.SectionTitle, $r.Count, $r.Severity) -ForegroundColor $col
        }
    }
    Write-Host ""
    Write-AuditLog "Report saved to: $reportPath" -Level SUCCESS

    if ($OpenReport) {
        Start-Process $reportPath
    }
}

# Entry point
Invoke-ADAudit
