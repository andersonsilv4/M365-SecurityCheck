# M365 Security Check

M365 Security Check helps the Bowes IT Solutions team review staff sign-ins, investigate unusual activity and check for related email activity. It generates a local HTML report with a timeline for each account.

**Want to see the report first?** Open [Example.html](Example.html) in a browser after downloading the project. It uses fictional data.

## Quick start

Use **PowerShell 7.4 or later** on Windows, macOS or Linux. Open PowerShell in the project folder and keep `Bowes.template.html` beside `M365-SecurityCheck.ps1`.

**1. Install the Microsoft Graph module** once per user.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery
```

**2. Review the past 48 hours.**

By default, the script sends public sign-in IP addresses to IP2Location.io for location estimates. Check the client's privacy policy before running it. To skip external IP and network lookups, add `-OfflineGeo -OfflineAsn`.

```powershell
./M365-SecurityCheck.ps1 -Hours 48
```

**3. Sign in** with the client's authorized administrator account. Follow the Microsoft instructions in your terminal and complete multi-factor authentication (MFA) if prompted. Use only the code from your own terminal. Never share it.

Use the same installation for multiple clients in the **Microsoft 365 global commercial cloud**. Sign in to one tenant per run. The script identifies the tenant and administrator from Microsoft Graph. It never selects a client based on a previous login. National cloud endpoints are not supported.

If you have access to multiple tenants, you can specify the expected tenant ID. The script stops if the signed-in tenant differs.

```powershell
./M365-SecurityCheck.ps1 -TenantId '11111111-2222-3333-4444-555555555555' -Hours 48
```

Replace the sample GUID with the client's tenant ID. Omit `-TenantId` for automatic detection. Each tenant needs its own permissions and consent.

**4. Open `{Tenant}-Report.html`** at the path shown in the terminal.

| Platform | Default report folder |
| --- | --- |
| Windows | `C:\BowesIT\M365-SecurityCheck\` |
| macOS and Linux | `~/BowesIT/M365-SecurityCheck/` |

The script uses the Microsoft Entra organization display name, for example `Contoso Canada-Report.html`. It replaces unsupported filename characters and uses the tenant ID if the name is unavailable. A successful run refreshes the same tenant's report. If another tenant has the same name, the script appends the tenant ID. A partial run keeps an existing report intact and writes the partial report to the evidence folder instead.

Use `-ReportFolder` to choose a different destination. Make sure only authorized staff can access it. The report works offline in a browser with JavaScript enabled. Select an employee in the account list to see the 20 most recent events. Select a sign-in or network row to open that specific event. Choose **Show all events** to expand the timeline. All times are in UTC.

## What to check first

1. **Check for missing data.** If the report says **Incomplete data**, open **Data quality** to see which sources failed.
2. **Review flagged sign-ins.** Confirm the time, app and device with the employee using a known phone number.
3. **If the employee denies the activity**, preserve the event IDs and follow your incident response procedure. Check **Mailbox security** for related events.

A flagged sign-in is a reason to investigate. A report with no alerts cannot rule out unauthorized access.

## Report sections

| Section | What to look for |
| --- | --- |
| Overview | Key findings, recommended next steps and accounts to review first |
| Security alerts | Critical sessions, high-priority events, other signals and related actions |
| Interactive sign-ins | Staff sign-ins that required user interaction |
| Background activity | Grouped application requests, background alerts and account timelines |
| MFA & authentication | Repeated verification failures, authentication changes and legacy client indicators |
| Networks | IP addresses, network operators, location estimates and shared connections |
| Office diagnostics | Repeated requests, error explanations and any later successful sign-in |
| Mailbox security | Email and mailbox events within two hours of a high-priority sign-in |
| Directory | Changes to permissions, authentication methods and policies |
| Administrators | Activity for the signed-in administrator and any additional admin accounts you specify |
| Data quality | Collection results, missing sources and geolocation usage |

Use the search box and filters to narrow the results. Select **Print / PDF** to print the current section or save it as a PDF.

### How to interpret the evidence

In **Background activity**, select a failed request group to open its latest event. The app guide at the bottom explains common applications. A request count measures log records, not password attempts. For example, error [50173](https://learn.microsoft.com/troubleshoot/entra/entra-id/app-integration/error-code-aadsts50173-grant-expired-revoked) means the previous authorization was revoked. Check the device and recent password or session changes before asking the user to sign in again.

- **Critical sessions.** A high-priority sign-in is linked to a successful send and a successful mail rule change in the same account and session. Each action must occur within two hours of a flagged sign-in. These are investigation leads. Verify message delivery and rule details independently.
- **Background activity.** Routine token renewals, individual failed checks and Office retries stay out of the overview. Microsoft risk indicators, matches to confirmed incident indicators and suspicious patterns still trigger review. A session seen on two device IDs in different reported countries within an hour warrants investigation. The signal cannot establish token theft.
- **MFA.** Three failed MFA requests in 15 minutes trigger a review by default. A later success within that window is flagged separately. Timeouts can also cause failures. Confirm any unexpected prompts with the employee.
- **Network types.** IPv4 and IPv6 are assessed equally. An IPv6 connection is not necessarily a backup. Both can be active at once. A carrier name alone cannot distinguish cellular service from fixed broadband. Unknown networks stay unclassified.
- **Protocol indicators.** A successful password grant (ROPC) warrants review. IMAP, POP and other legacy client labels alone do not establish the authentication method.


- **New IP address.** A new IP alone does not trigger an alert. When sign-in history is available, the script checks whether both the country and device are new to the account over the previous seven days.
- **Different cities.** Microsoft Entra ID estimates the location at sign-in. The selected provider supplies a separate estimate. Mobile networks, office gateways and VPNs can make the same connection appear in different cities.
- **Repeated Office requests.** One prompt can trigger several background retries. A later successful sign-in does not confirm that an Office activation issue has been resolved.
- **Related email activity.** A matching account and session provide stronger evidence than timing alone. Check the audit event in Microsoft Purview and use Exchange message trace to verify delivery.

## When to use the full Exchange review

The default mode uses **one Microsoft Graph sign-in** to review sign-ins, directory changes and Exchange audit history. It creates an audit search in Microsoft Purview and waits up to 10 minutes for the results.

Use **Full Exchange** to inspect current inbox rules and mailbox forwarding. Install the Exchange module once, then run the script with `-FullExchange`.

```powershell
Install-Module ExchangeOnlineManagement -Scope CurrentUser -MinimumVersion 3.7.2 -Repository PSGallery
./M365-SecurityCheck.ps1 -Hours 48 -FullExchange
```

This mode requires **two sign-ins**, one for Microsoft Graph and one for Exchange Online. Use the same account for both. If the account or tenant differs, the script stops the Exchange queries.

The default audit search does not inspect current forwarding settings. With `-FullExchange`, the report hides verified internal forwarding and lists external or unresolved destinations separately. To include internal mailbox forwarding and enabled forwarding or redirect rules, use the following command. It enables the full Exchange review automatically.

```powershell
./M365-SecurityCheck.ps1 -Hours 48 -IncludeInternalForwarding
```

Administrator mailboxes appear under **Administrators**. The review does not trace every possible delivery path through transport rules or nested groups. Check ambiguous names, contacts and group membership before concluding that mail left the organization.

Neither mode changes mailboxes, messages or security policies.

## Permissions and troubleshooting

| If you need to… | Check the following |
| --- | --- |
| Read sign-ins and directory changes | Delegated `AuditLog.Read.All` and `User.Read` permissions and an appropriate Microsoft Entra role, such as Reports Reader |
| Search Exchange audit history in default mode | Delegated `AuditLogsQuery-Exchange.Read.All` permission and access to Microsoft Purview Audit search |
| Run the full Exchange review | Access to `Search-UnifiedAuditLog`, `Get-Mailbox`, `Get-InboxRule`, `Get-Recipient` and `Get-AcceptedDomain` |

An administrator may need to grant consent. Check the client's Microsoft Entra ID licence requirements for sign-in logs (P1 or P2) and detailed risk information (P2). Retention periods and reporting delays can affect the results.

If a search times out or reaches a result limit, retry with a shorter period, such as `-Hours 12`. The script accepts 1 to 168 hours. Use an interactive PowerShell session. The `-Stage` parameter is for internal use.

## Optional settings

<details>
<summary>Adjust the review period and Office filters</summary>

Review the 96 hours ending at a specific UTC time. Limit the Office diagnostics to two employees while keeping the security review tenant-wide.

```powershell
./M365-SecurityCheck.ps1 -Hours 96 -EndUtc '2026-05-01T12:00:00Z' -OfficeUPN 'alex@example.org','sam@example.org'
```

The default threshold is five events in 15 minutes. Use `-MfaThreshold` to adjust the separate MFA threshold (default 3). Use `-Threshold` and `-Minutes` to adjust the settings for repeated sign-in attempts and Office diagnostics.

</details>

<details>
<summary>Customize the client configuration</summary>

Edit `tenants/<tenant-id>/monitor.local.json` after the first run. Keep the existing `tenant` value. The signed-in account is always treated as an administrator in the report.

**Upgrading an existing installation?** On first use, the script imports settings from the original `monitor.local.json` only if its tenant ID matches. The original file remains unchanged. The previous administrator is added to `adminAccounts`. Future runs use the tenant-specific file. Update any scheduled commands to use the new script name. Use an interactive session for authentication.

| Setting | What to add |
| --- | --- |
| `adminAccounts` | Additional administrator email addresses to display separately |
| `original` | IP addresses from confirmed incidents |
| `expanded` | Related IP addresses that may also be shared by legitimate users |
| `sessions` | Session IDs from previous incidents |
| `providers` | Network operator names by autonomous system number (ASN) |
| `networkTypes` | Verified IP labels, for example `{"192.0.2.1":"Office","2001:db8::2":"Mobile"}`. Other supported values are `VPN`, `Proxy` and `Hosting`. Review dynamic addresses regularly. |
| `ipLookups` | Manual location notes by IP address, including the source |

Use JSON arrays for the first four settings. For example, set `adminAccounts` to `["admin@example.org"]`. Use JSON objects for `providers` and `ipLookups`, such as `{"852":"TELUS"}` and `{"192.0.2.1":"Example City (manual lookup)"}`. Manual notes and network labels do not suppress security alerts.

</details>

<details>
<summary>Manage external lookups and daily limits</summary>

- **IP locations.** The script checks each distinct public sign-in IP address, prioritizing alerts. It reuses successful results from a tenant-specific and provider-specific cache (default: `geo.ip2location.local.json`) for 24 hours. Each uncached address requires at most one HTTPS request per run. Use `-OfflineGeo` to disable these lookups.
- **Network operators.** The script checks local ASN labels first, then RIPEstat and IPverse for unknown networks. These requests include the ASN. Use `-OfflineAsn` to disable external ASN lookups.
- **Daily limit.** Each project folder shares a daily request budget across clients. The default is 1,000 attempts for IP2Location.io and 500 each for DB-IP and MaxMind. Use `-GeoLimit 100` to lower that limit. The local counter in the provider’s quota file resets at midnight in the `Europe/Paris` time zone. Failed attempts count towards the limit.
- **Service limits.** The provider's quota may differ or be shared with other computers. The script pauses new lookups if it reaches the local limit or receives HTTP 403 or 429. It never falls back to unencrypted HTTP.

External services can see the public IP address of the computer making the request. The script does not send employee names, email addresses, authentication tokens or sign-in times to these services.

</details>

## Protect client data

**Treat the entire report as confidential.** The HTML file contains data from every section, including sections that are not currently visible.

Each run stores JSON evidence and `SHA256.txt` in a separate temporary folder under the system temporary directory (`%TEMP%` on Windows). The terminal displays the path. The system may delete temporary files. For investigations, use `-OutputFolder` to specify a new, restricted evidence folder and archive a copy of the HTML report before the next run. Protect the local configuration and IP cache as well. Never commit client data to Git.

## Comparing IP locations

The overview shows a specific employee only when a review signal merits attention. Otherwise, the network card summarizes shared IPs. Open **Networks**, select an account and use **Check IP on WhatIsMyIPAddress** for a manual cross-check. Clicking the link sends that IP to the external site. The script does not scrape the site.

[IP2Location.io](https://www.ip2location.io/) is the default and requires no API key for the anonymous endpoint. The report shows the provider's proxy assessment when available. A negative result cannot rule out a proxy or prove a sign-in is legitimate. To use DB-IP, add `-GeoProvider DB-IP`. To use [MaxMind GeoLite City](https://dev.maxmind.com/geoip/docs/web-services/) instead, run the following command.

```powershell
./M365-SecurityCheck.ps1 -Hours 48 -GeoProvider MaxMind
```

Enter your MaxMind account ID and licence key at the local credential prompt. The script uses HTTPS and separate caches and counters for each provider. Check your account quota and the client's data sharing policy first. The optional accuracy radius is in kilometres. It describes uncertainty around an estimated network location. It cannot verify a person's physical location.

For office networks, check the firewall's public WAN address at the time of the event. Record verified locations in `ipLookups`. A shared address or a familiar city alone cannot establish that a sign-in was legitimate.

## Microsoft documentation

- [Microsoft Graph sign-in logs (beta)](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta)
- [Microsoft Purview audit searches](https://learn.microsoft.com/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0)
- [Exchange Online audit log searches](https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog)
