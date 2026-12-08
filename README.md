# Active Directory 360 (ad360)

A dashboard and hardening console for an on-premises Active Directory domain. It shows the AD layout, a live monitor for Entra Connect Sync, the state of 27 AD hardening items, and post-quantum (PQC) readiness. Hardening fixes are applied from the console, one item at a time, with a preview, a journal and a rollback.

- **Detection vs. fixes.** Heat Map 360 ([heatmap-360](https://github.com/sectechtalk/heatmap-360)) owns detecting hardening issues. ad360 owns deploying the fixes. The checks live in one self-contained file (`hardening\HardeningChecks.ps1`) so both apps can run the same logic.
- **Sync engine.** ad360 is built around Entra Connect Sync. The Cloud Sync, Scope overlap and Sync comparison pages show whether Entra Cloud Sync is also running and whether any object is claimed by both.
- **No remoting.** ad360 never uses PowerShell remoting (WinRM) and never needs it enabled. It uses LDAP, SMB and RPC/DCOM only. See [How ad360 reaches AD](#how-ad360-reaches-ad).
- **Where it runs.** The console runs on **APP01** (the Connect Sync server) from `C:\src\ad360`, port 8360, Windows sign-in limited to `CONTOSO\Domain Admins`. Everything except the Connect Sync pages can also run from a machine outside the domain (for example ADMIN01) with a DC and a credential passed in at run time, which is the preferred way. See [Running from outside the domain](#running-from-outside-the-domain).

Everything is Windows PowerShell 5.1 and a static web page. There is nothing to install or fetch beyond the RSAT ActiveDirectory module, the ADSync module on the Connect Sync server, and (optionally) `Microsoft.Graph.Authentication`. All collectors are **read-only**.

## Run it

Every command in this README says which machine, which shell and which folder. "Windows PowerShell 5.1" is `powershell.exe`; "PowerShell 7" is `pwsh.exe`. "Elevated" means **Run as administrator**.

### Quick reference

| Task | Machine | Shell | Folder | Command |
|---|---|---|---|---|
| Start the console (web page) | APP01 | Windows PowerShell 5.1, elevated | `C:\src\ad360` | `.\Start-Ad360.ps1 -SignIn` |
| Collect once, no web server | APP01 | Windows PowerShell 5.1, elevated | `C:\src\ad360` | `.\Invoke-Ad360Collect.ps1` |
| Preview hardening items | APP01 (or ADMIN01 with `-Server`/`-Credential`) | Windows PowerShell 5.1, elevated | `C:\src\ad360` | `.\Invoke-Ad360Hardening.ps1` |
| Apply or roll back one hardening item | APP01 (or ADMIN01 with `-Server`/`-Credential`) | Windows PowerShell 5.1, elevated, as a Domain Admin | `C:\src\ad360` | `.\Invoke-Ad360Hardening.ps1 -Id <id> -Apply` / `-Rollback` |
| GPO status, sync, precedence, diff, history | APP01 (or ADMIN01 with `-Server`/`-Credential`) | Windows PowerShell 5.1, not elevated | `C:\src\ad360` | `.\Invoke-Ad360Gpo.ps1 ...` |
| Add the GPO audit entries (once) | APP01 (or ADMIN01 with `-Server`/`-Credential`) | Windows PowerShell 5.1, elevated, as a Domain Admin | `C:\src\ad360` | `.\gpo\Set-GpoAuditSacl.ps1 -Apply` |
| Offline GPO tests | any Windows machine with the repo | Windows PowerShell 5.1 or PowerShell 7, not elevated | the repo folder | `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Gpo.ps1` |
| Open the firewall port (once) | APP01 | Windows PowerShell 5.1, elevated | any | see [Access and sign-in](#access-and-sign-in) |

### Start the console

Machine: **APP01**. Shell: **Windows PowerShell 5.1, elevated**. Folder: **`C:\src\ad360`**.

```powershell
cd C:\src\ad360
.\Start-Ad360.ps1 -SignIn
```

This starts the web server on port 8360 (`port`) and opens http://localhost:8360/. From other lab machines use http://<server>:8360/ (Domain Admins only). Starting it from PowerShell 7 also works: the script relaunches itself in Windows PowerShell 5.1, because the ADSync module only loads there. Leave the window open; closing it stops ad360.

| Switch | Effect |
|---|---|
| `-SignIn` | Signs in to Microsoft Graph with read-only scopes (see [Graph permissions](#graph-permissions)). Without it everything else still works; Expected sync just can't check what is actually in Entra |
| `-NoBrowser` | Don't open the page |
| `-Port <n>` | Override `port` from `config.json` |

`Start-Ad360.ps1` runs three things in one process:

- the collectors every 60 seconds (`refreshSeconds`) in a background runspace; the Hardening and PQC collectors only re-check every 15 minutes (`hardening.refreshMinutes`) because they take about a minute;
- the GPO change watcher (`gpo\Watch-GpoChanges.ps1`) in its own runspace when `gpo.enabled` and `gpo.watch` are on (see [Group Policy tracking](#group-policy-tracking));
- the web server. The page polls every 5 seconds. **Refresh now** starts a collection at once.

### Collect once without the web server

Machine: **APP01**. Shell: **Windows PowerShell 5.1, elevated** (PowerShell 7 relaunches into 5.1). Folder: **`C:\src\ad360`**. Use this for a scheduled task or a quick check.

```powershell
cd C:\src\ad360
.\Invoke-Ad360Collect.ps1                       # every collector
.\Invoke-Ad360Collect.ps1 -Only hardening,pqc   # just these
```

The results land in `data\*.json` (git-ignored; never commit scan output).

## Access and sign-in

`config.json` `"listen"` decides who can reach the page:

| `listen` | Binds to | Who gets in |
|---|---|---|
| `localhost` (default when the key is missing) | `http://localhost:<port>/` | Anyone on that machine |
| `network` (what this repo's `config.json` ships) | `http://+:<port>/`, every interface | Windows sign-in (Negotiate: Kerberos or NTLM) is required, and the user must be in a group in `allowedGroups`. The shipped value is `CONTOSO\Domain Admins`; if the list is empty it falls back to `BUILTIN\Administrators` |

At start-up the server prints each address it answers on (computer name, FQDN and IPv4 addresses). Network mode also needs an inbound Windows Firewall rule. Keep it limited to the lab subnet and the Domain profile:

```powershell
New-NetFirewallRule -DisplayName 'ad360 (TCP 8360)' -Direction Inbound -Protocol TCP -LocalPort 8360 -RemoteAddress LocalSubnet -Profile Domain -Action Allow
```

Run that once on **APP01** in **Windows PowerShell 5.1, elevated** (any folder).

Traffic is **plain HTTP**. Use it only on the lab network.

## Getting around

The left pane lists the pages in three sections, **New hire**, **Directory** and **Sync**; click a section header to fold it. To pin something, hover a page in the pane, or a section heading on any page, and click its star (☆). Pinned items show up under **Favorites** in the pane and as chips in the header. Hide the pane with ☰ or the `[` key; the header favorites still work. Favorites and the pane setting are kept in your browser's local storage. A favorite's address (for example `#connect/run-errors`) works as a bookmark too.

## What each page shows

| Section | Page | Source | Contents |
|---|---|---|---|
| New hire | Start here, Project setup, Feature requests | static | The pages every 360 app opens with: a first-hour walk-through, how ad360 runs and what each part needs, and a link that files a ticket in r360 with Active Directory 360 picked |
| Directory | Overview | all | Status tiles per area (including DC PQC readiness and the NSA deadline countdown), then every finding sorted worst first |
| Directory | AD layout | ActiveDirectory module | Forest and domain functional levels, schema version, UPN suffixes, Recycle Bin, tombstone lifetime, FSMO holders, sites, subnets and site links, DCs (OS, GC, RODC, roles, LDAP reachability), replication, object counts, OU tree with per-OU counts |
| Directory | Hardening | `hardening\HardeningChecks.ps1` | The 27 hardening items: current state, target, readiness evidence, what the automation would change, and the exact `Invoke-Ad360Hardening.ps1` commands to preview, apply and roll back. Filters for To do, Ready to apply, Blocked and In place, plus the change journal. The page itself changes nothing |
| Directory | PQC readiness | `collectors\Get-PqcReadiness.ps1` | DC readiness, weak-algorithm certificate sign-ins and the NSA deadline countdown (details [below](#pqc-readiness)) |
| Directory | Group Policy (data only for now) | `gpo\` module | `data\gpo.json`: the GPMC-style tree (domain, OUs, sites) with links, Block Inheritance and the calculated GPO order per container, every GPO with its status, delegation, WMI filter, description and settings, plus who changed what. `data\gpo-effective.json`: the winning value and GPO for every setting per container. The page itself comes next; use `Invoke-Ad360Gpo.ps1` meanwhile |
| Sync | Connect Sync | ADSync module, Application log | Staging mode, scheduler (and whether it is overdue), last run per connector and run profile, last export counts, pending exports, connector scope, failed runs with per-object errors, sync rules (custom and no-flow), delete threshold, Connect Health agent |
| Sync | Cloud Sync | agent services, Admin event log, trace log, Graph | Kept to confirm Cloud Sync stays disabled: agent and updater services, agent error events and, from Graph, each provisioning job's status and scope |
| Sync | Scope overlap | the above + AD | Connect's include and exclude lists next to Cloud Sync's containers, and the users, groups and contacts both engines would claim |
| Sync | Expected sync | ADSync connector spaces, AD, Graph | Every user, group, contact, computer and gMSA in AD, with what Connect Sync plans for it (synced, will add, update or delete, filtered, out of scope, and why), which engine is expected to own it, and, when Graph is signed in, whether it is actually in Entra |
| Sync | Sync rules | ADSync rules | Every Connect Sync rule: precedence, direction, connector, object types, link type, scoping filter, join and each attribute flow, plus how to change rules safely |
| Sync | Sync comparison | static | A side-by-side table of Connect Sync and Cloud Sync features |

## Hardening

The 27 items, by category:

| Category | Items |
|---|---|
| Network protocols | `llmnr`, `netbios`, `smbv1`, `smb-signing`, `tls-legacy` |
| Domain controllers | `ldap-signing`, `ldap-channel-binding`, `spooler-dc` |
| Authentication | `ntlmv1`, `kerberos-aes` |
| Credentials | `asrep-roast`, `passwd-notreqd`, `password-policy`, `laps`, `krbtgt` |
| Privileged access | `kerberoastable-admins`, `protected-users`, `sensitive-admins`, `unconstrained-delegation`, `machine-account-quota`, `pre2000-compat`, `privileged-groups` |
| Recovery | `recycle-bin` |
| Certificate Services | `adcs-esc1`, `adcs-template-crypto`, `adcs-pqc-templates`, `adcs-ca-crypto` |

Readiness evidence comes from the DCs' logs, for example unsigned LDAP binds (event 2887), NTLMv1 logons and RC4 tickets.

Changes are made only with `Invoke-Ad360Hardening.ps1`, which is read-only unless you add `-Apply` or `-Rollback`. ad360 deploys hardening; hm360 detects it.

Machine: **APP01**, or a non-domain machine such as ADMIN01 with `-Server <dc>` and `-Credential` added to each line. Shell: **Windows PowerShell 5.1, elevated**, signed in as (or passing the credential of) a **Domain Admin**. Folder: **`C:\src\ad360`**.

```powershell
cd C:\src\ad360
.\Invoke-Ad360Hardening.ps1                                    # list items and status
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing                   # preview one item
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing -Apply -WhatIf    # dry run
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing -Apply            # asks once, journals, re-checks
.\Invoke-Ad360Hardening.ps1 -Id protected-users -Apply -Targets adm-jdoe
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing -Rollback
```

Rules the script follows:

- One confirmation per item. Items whose readiness is *blocked* are refused unless you add `-Force`.
- Per-object items with a warning (break-glass admin, service accounts, Authenticated Users) are skipped unless named with `-Targets`.
- Every change is journaled in `data\hardening-journal\` with the previous values, then the item is re-checked.
- Machine settings go into one GPO per item, named "ad360 Hardening - ...", linked at order 1. Security options go in the GPO's security template so they beat the Default Domain Controllers Policy.
- Rollback removes the GPO and writes back the recorded registry values, because security options stay on machines after a GPO is removed.
- Not reversible: AD Recycle Bin, the LAPS schema extension and a krbtgt reset.

GPO changes reach DCs within about 5 minutes and other machines within 90-120 minutes, or run `gpupdate /target:computer` on the machine. `tls-legacy` sets SCHANNEL TLS 1.0 and 1.1 (server and client) to `Enabled=0` and `DisabledByDefault=1` through the GPO "ad360 Hardening - TLS 1.0 and 1.1 off"; machines need a reboot.

### Certificate Services and post-quantum items

Three items cover AD CS crypto, following NSA PP-26-4956 (Dec 2026), CNSA 2.0 and Microsoft's AD CS PQC guidance. Templates and the CA's published list are read and changed over LDAP only; the CA's registry is read over SMB.

| Item | Checks | Automation |
|---|---|---|
| `adcs-template-crypto` | Every published template uses a CNG provider, RSA 3072+ or P-384, and SHA-256+ | CNG templates are edited in place. A legacy (v1/v2, CSP) template is superseded by an existing strong template with the same EKUs and subject rules; otherwise ad360 creates a `<name>-CNG` copy (RSA 3072, SHA256, Software KSP), publishes it on the same CAs and lets it supersede the old one. CA, domain controller and EFS recovery templates change only when named with `-Targets`. Old templates stay published until you unpublish them |
| `adcs-pqc-templates` | An enterprise CA with an ML-DSA key exists and publishes ML-DSA templates; ML-DSA and classical templates are not mixed on one CA | With `-Targets <template>`, creates a `PQC<name>` ML-DSA twin (same parameter set as the existing ML-DSA templates) on the ML-DSA CA, with Enroll but not Autoenroll. ML-DSA templates never supersede classical ones: Kerberos, smart card logon, IIS TLS, EFS and S/MIME cannot use ML-DSA yet |
| `adcs-ca-crypto` | Every enterprise CA, root and NTAuth certificate: RSA 3072+ / P-384 or ML-DSA, SHA-256+ signatures (including the CA's own `CNGHashAlgorithm`), more than a year to expiry | Manual: the item lists the certutil steps to run on the CA (backup, hash change, renew with a new key, separate ML-DSA hierarchy) |

Same machine, shell and folder as above:

```powershell
cd C:\src\ad360
.\Invoke-Ad360Hardening.ps1 -Id adcs-template-crypto -Apply                 # supersede or copy the weak templates
.\Invoke-Ad360Hardening.ps1 -Id adcs-pqc-templates -Apply -Targets <template>
.\Invoke-Ad360Hardening.ps1 -Id adcs-template-crypto -Rollback              # deletes the copies, removes the supersedes
```

## Group Policy tracking

The `gpo\` module keeps a full picture of Group Policy and a history of every change. It is read-only against AD.

**How it stays current without polling.** At first start it does one full pull: every GPO, link (`gPLink`), Block Inheritance (`gPOptions`), WMI filter and GPO permission over LDAP, and each GPO's files from SYSVOL once. It saves the DC's `highestCommittedUSN` as a checkpoint. After that, `gpo\Watch-GpoChanges.ps1` (started by `Start-Ad360.ps1` in its own runspace) registers LDAP change notifications on the domain and Configuration partitions, so the DC pushes changes. When a GPO, OU, the domain object, a site or a WMI filter changes, it waits 10 seconds of quiet (`gpo.debounceSeconds`) and asks the DC for objects with `uSNChanged` above the checkpoint. It re-reads SYSVOL only for GPOs whose `versionNumber` or CSE list changed. After a restart it carries on from the checkpoint. A full pull happens again only if the DC or its database changes (USNs are per DC), or once a day (`gpo.fullResyncHours`) to catch SYSVOL edits that skipped the version bump. The 60-second collector runs the same sync every 15 minutes (`gpo.safetyPollMinutes`) as a safety net while the watcher is up, and on every cycle if it isn't.

**What is captured per GPO.** Name, GPMC comment (`GPO.cmt`), created and modified, status (computer/user halves), AD and SYSVOL versions, WMI filter, owner, delegation and security filtering (merged per trustee like GPMC's Delegation tab), CSEs, links, every file in its SYSVOL folder with a SHA-256, and every setting as one entry with the same keys as the ADMIN01 baseline YAML (`source`, `path`, `name`, `value`, `type`, plus `scope` and `display`):

| Source | From |
|---|---|
| `registry.pol/machine`, `registry.pol/user` | Administrative Templates (`Registry.pol`) |
| `secedit` | Security settings (`GptTmpl.inf`): account policies, Event Audit, user rights (SIDs and names), security options, restricted groups, services, file and registry ACLs |
| `auditpol` | Advanced Audit Policy (`audit.csv`) |
| `scripts`, `psscripts` | Startup, shutdown, logon and logoff scripts |
| `preferences/<type>` | Group Policy Preferences. A `cpassword` is never stored; the GPO is flagged instead (MS14-025) |

**Explain text.** `data\gpo-catalog.json` holds the display name and explain text of every Administrative Template policy from the Central Store (ADMX/ADML, `gpo.culture`), rebuilt when the Central Store changes, plus `gpo\catalog\security-settings.yaml` for security settings. The pop-out panel will read it; `-Show` uses it now.

**Who changed it.** Two sources, combined per change:
- `msDS-ReplAttributeMetaData` (LDAP, no auditing needed) gives when each attribute changed and on which DC.
- Event 5136 (5137 create, 5141 delete) from that DC's Security log, read over Remote Event Log RPC (`Get-WinEvent -ComputerName`), gives who. This needs the narrow audit entries below. If the log can't be read, the change keeps its time and DC and the person shows as unknown.

Turn on the audit entries yourself, once. Machine: **APP01** (or ADMIN01 with `-Server <dc> -Credential (Get-Credential <DOMAIN>\<admin>)` added). Shell: **Windows PowerShell 5.1, elevated**, as a **Domain Admin**. Folder: **`C:\src\ad360`**. ad360 never applies these for you.

```powershell
cd C:\src\ad360
.\gpo\Set-GpoAuditSacl.ps1                              # preview: what is missing, and whether DCs audit DS changes
.\gpo\Set-GpoAuditSacl.ps1 -Apply                       # add the audit entries (asks once, journals to data\gpo-cache)
.\gpo\Set-GpoAuditSacl.ps1 -Apply -EnableSubcategory    # also create "ad360 Audit - Directory Service Changes" on the Domain Controllers OU
.\gpo\Set-GpoAuditSacl.ps1 -Remove                      # take the audit entries out again
```

It audits only writes to the GPO attributes that matter (`versionNumber`, `gPCMachineExtensionNames`, `gPCUserExtensionNames`, `gPCWQLFilter`, `displayName`, `flags`, `gPCFileSysPath`) and GPO permission changes, GPO create/delete, `gPLink`/`gPOptions` on the domain, OUs and sites, and WMI filters. That is a handful of events a day. SYSVOL file auditing (4663) is not used.

**History repo.** Every detected change becomes one commit in a separate git repo (`gpo.historyPath`, default `data\gpo-history`; set `gpo.historyRemote` to a private GitHub repo to push there). The commit author is the person from event 5136 and the author date is when they made the change. The message lists each change and per-setting old and new values, with `Changed-By`, `Changed-At` and `Originating-DC` trailers. Layout: `soms.yaml` (containers, links, Block Inheritance), `wmi-filters.yaml`, `gpos/<GUID>/gpo.yaml`, `gpos/<GUID>/settings.yaml`. Git for Windows must be on `PATH`.

**Precedence.** ad360 calculates, for any container, user or computer, which GPOs apply and which one wins each setting: Local, then site, domain and OUs; link order; enforced; Block Inheritance; disabled links and GPO halves; security filtering (with a real user's or computer's token when you name one); WMI filters (marked conditional); loopback merge and replace; a GPO linked twice applies once. Every GPO that sets a value is listed with its precedence, and the winner is marked. For what a machine really applied, `-Rsop` reads its RSoP over WMI/DCOM on demand and compares it with the calculation.

Machine: **APP01** (or ADMIN01, see below). Shell: **Windows PowerShell 5.1**, not elevated, as a Domain Admin (the who-changed lookup reads the DCs' Security logs and `-Rsop` needs admin rights on the target machine; a plain domain user only gets GPOs and settings). Folder: **`C:\src\ad360`**. Nothing here changes AD.

```powershell
cd C:\src\ad360
.\Invoke-Ad360Gpo.ps1                                                   # status and the last 10 changes
.\Invoke-Ad360Gpo.ps1 -Sync [-Full]                                     # sync now
.\Invoke-Ad360Gpo.ps1 -Show -Gpo 'Default Domain Policy'                # every property and setting, with explain text
.\Invoke-Ad360Gpo.ps1 -Precedence -Target 'OU=Servers,DC=contoso,DC=example'  # applied GPOs and winners for a container
.\Invoke-Ad360Gpo.ps1 -Precedence -Target APP01 -Setting LmCompatibilityLevel
.\Invoke-Ad360Gpo.ps1 -Precedence -Target adm-jdoe -Scope user -Loopback APP01
.\Invoke-Ad360Gpo.ps1 -Diff -At '2026-12-01'                            # every GPO, link and filter change since then
.\Invoke-Ad360Gpo.ps1 -Diff -At '2026-12-01' -Target 'OU=Servers,DC=contoso,DC=example'   # effective result then vs. now, per setting, with who and when
.\Invoke-Ad360Gpo.ps1 -History -Gpo 'Default Domain Policy' -Setting MinimumPasswordLength
.\Invoke-Ad360Gpo.ps1 -Rsop -Computer APP01
```

Add `-OutFile <file>.yaml` to any of them to save the result as YAML. A point-in-time diff checks out the old commit, recalculates precedence from it, and compares setting by setting with now (or `-To <date or commit>`).

**Running from outside the domain.** Pass `-Server <DC name or IP>` and `-Credential` on the command line, or set `gpo.server` and `gpo.credentialFile` in `config.json` (same DPAPI file format as `hardening.credentialFile`; when empty they fall back to the hardening values). The command line wins over `config.json`. LDAP is signed and sealed with that credential, SYSVOL is opened with it over SMB, and the Security log and RSoP reads pass it too. For example, from a machine outside the domain:

```powershell
# ADMIN01, Windows PowerShell 5.1, not elevated, folder C:\src\ad360
.\Invoke-Ad360Gpo.ps1 -Sync -Full -Server <DC IP> -Credential (Get-Credential CONTOSO\Administrator)
```

**Tests.** `tests\Test-Gpo.ps1` checks the parsers, YAML, precedence rules and history repo offline (no AD). Run it on any Windows machine with the repo, in Windows PowerShell 5.1 or PowerShell 7, not elevated, from the repo folder:

```powershell
cd C:\src\ad360
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Gpo.ps1
```

**Next (designed for, not built yet):** the Group Policy page (clickable tree, pop-out panel with every property and explain text, per-setting history), and actions from it: roll back a change from the history repo, override with a new GPO, block or enforce a link, and a full backup and restore that also covers what `Backup-GPO` misses (links, `gPOptions`, WMI filters, delegation, Central Store, starter GPOs, referenced files).

## PQC readiness

`collectors\Get-PqcReadiness.ps1` writes `data\pqc.json` (read-only, every `hardening.refreshMinutes`). "Weak" means below the NSA PP-26-4956 floor: RSA under 3072, ECC under P-384, or SHA-1.

- **Domain controllers**: OS build (Windows Server 2025, build 26100, is needed for ML-DSA in AD CS and hybrid TLS) and the KDC certificate's algorithm, from the DC's computer object or its certificate store over remote registry.
- **Weak sign-ins**: logon certificates published on users and computers, `altSecurityIdentities` mappings (weak types and SHA-1 based), Windows Hello for Business, FIDO and device keys from `msDS-KeyCredentialLink` with their key size, and PKINIT logons from DC event 4768.
- **NSA deadlines**: a countdown to 12/31/2030 (key establishment) and 12/31/2031 (signatures), also shown on the Overview next to a DC readiness tile.

## How ad360 reaches AD

No PowerShell remoting (WinRM) is used anywhere, and none needs to be enabled.

| What | How |
|---|---|
| Directory reads and writes | RSAT ActiveDirectory module (AD Web Services) and LDAP with signing and sealing |
| GPOs | GPO files in SYSVOL on the PDC over SMB |
| Machine settings and services | Remote registry and `sc.exe` over SMB (TCP 445) |
| GPO change notifications | LDAP change notification control on the domain and Configuration partitions (port 389, signed and sealed) |
| RSoP for one machine | WMI over DCOM, on demand only (`Invoke-Ad360Gpo.ps1 -Rsop`) |
| DC event logs | Remote Event Log RPC when the DC firewall allows "Remote Event Log Management". Otherwise the Directory Service and System logs are read over WMI (DCOM), the Security log (NTLMv1, RC4 and PKINIT evidence) is skipped, and those items show readiness *check* |
| Connect Sync | ADSync module and the Application log on the Connect Sync server |
| Entra | Microsoft Graph `GET` requests only |

### Running from outside the domain

This is the preferred way to run ad360: from a machine that is not joined to the domain (for example a WORKGROUP admin workstation), with a DC and a credential passed in at run time. Nothing is stored in the repo.

1. Get the code once. Machine: **ADMIN01**. Shell: **Windows PowerShell 5.1**, not elevated. Git for Windows must be installed.

   ```powershell
   New-Item -ItemType Directory C:\src -Force | Out-Null
   cd C:\src
   git clone https://github.com/sectechtalk/ActiveDirectory-360.git ad360
   cd C:\src\ad360
   ```

2. Run the scripts with `-Server` and `-Credential`. Machine: **ADMIN01**. Shell: **Windows PowerShell 5.1, elevated** for hardening and the audit entries, not elevated for `Invoke-Ad360Gpo.ps1`. Folder: **`C:\src\ad360`**. The credential is used for LDAP and for an IPC$ session to each machine.

   ```powershell
   .\Invoke-Ad360Hardening.ps1 -Server <dc fqdn or IP> -Credential (Get-Credential CONTOSO\<admin>)
   .\Invoke-Ad360Gpo.ps1 -Sync -Server <dc fqdn or IP> -Credential (Get-Credential CONTOSO\<admin>)
   .\gpo\Set-GpoAuditSacl.ps1 -Server <dc fqdn or IP> -Credential (Get-Credential CONTOSO\<admin>)
   ```

3. For the collectors (which run unattended), set `hardening.server` and `hardening.credentialFile` (and optionally `gpo.server`, `gpo.credentialFile`) in `config.json`. Make the file on the same machine, as the same Windows user that will run ad360, in Windows PowerShell 5.1: `Get-Credential CONTOSO\<admin> | Export-Clixml C:\src\ad360\data\ad.cred`. DPAPI means only that Windows user on that machine can read it; `data\` is git-ignored. Never commit it.

The Connect Sync pages still need to run on APP01 (the Connect Sync server), because the ADSync module is local.


## Graph permissions

`-SignIn` (`cloudSync.graphMode: "delegated"`) requests only read scopes: `Synchronization.Read.All`, `Application.Read.All`, `Organization.Read.All`, `AuditLog.Read.All`, `User.Read.All` and `Group.Read.All`. Sign in as a Hybrid Identity Administrator, or another role that can read synchronization jobs. Provisioning logs need Entra ID P1; without it that table says so.

For unattended runs, register an app with the same scopes as **application** permissions and a certificate, then set:

```json
"cloudSync": { "graphMode": "certificate", "clientId": "<app id>", "certificateThumbprint": "<thumbprint in Cert:\\CurrentUser\\My or LocalMachine\\My>" }
```

The Graph token stays in memory in the ad360 process and is never written to disk.

## Configuration (`config.json`)

| Key | Meaning |
|---|---|
| `port` | Web server port (8360) |
| `listen` | `localhost` or `network`; see [Access and sign-in](#access-and-sign-in) |
| `allowedGroups` | Groups allowed in when `listen` is `network` |
| `refreshSeconds` | Collector interval |
| `domain`, `tenantId` | Target domain and Entra tenant |
| `connectSync.adConnectorName`, `connectSync.aadConnectorName` | The Connect Sync connector names |
| `connectSync.overdueGraceMinutes` | How late the next scheduled cycle can be before it is flagged |
| `hardening.refreshMinutes` | How often the Hardening and PQC checks re-run (15) |
| `hardening.probeMembers` | Also read the settings of every Windows member machine reachable on SMB 445, not only DCs |
| `hardening.eventDays` | How many days of DC events count as readiness evidence (7) |
| `hardening.server`, `hardening.credentialFile` | DC and DPAPI credential file for running from outside the domain |
| `gpo.enabled`, `gpo.watch` | GPO tracking and the change-notification watcher (both on) |
| `gpo.server`, `gpo.credentialFile` | DC and DPAPI credential for the GPO module (fall back to `hardening.*`) |
| `gpo.historyPath`, `gpo.historyRemote` | Local GPO history repo and an optional remote to push to |
| `gpo.fullResyncHours`, `gpo.safetyPollMinutes`, `gpo.debounceSeconds` | Daily full re-check (24), safety-net sync while the watcher runs (15), quiet time before a sync (10 s) |
| `gpo.readSecurityLog` | Look up who made each change in the DCs' Security logs (event 5136) |
| `gpo.writeEffective`, `gpo.culture` | Write `data\gpo-effective.json`; ADML language for explain text |
| `cloudSync.graphMode` | `delegated`, `certificate` or `none` |
| `cloudSync.assumedScopeContainers` | The Cloud Sync scope to assume when Graph is not available |

## Layout

```
Start-Ad360.ps1            web server (HttpListener) + collection timer
Invoke-Ad360Collect.ps1    runs the collectors, writes data\summary.json
Invoke-Ad360Hardening.ps1  preview, apply and roll back hardening items
collectors\
  Common.ps1               shared helpers
  Get-AdLayout.ps1         forest, domains, sites, DCs, FSMO, OU tree, counts
  Get-ConnectSync.ps1      Entra Connect Sync
  Get-CloudSync.ps1        Entra Cloud Sync agent and Graph synchronization jobs
  Get-SyncOverlap.ps1      scope overlap between the two engines
  Get-SyncExpected.ps1     expected sync result per AD object
  Get-Hardening.ps1        runs the hardening checks and plans each fix
  Get-PqcReadiness.ps1     DC readiness and weak certificate sign-ins
  Get-GpoState.ps1         GPO sync (full once, then changes since the USN checkpoint)
Invoke-Ad360Gpo.ps1        GPO status, sync, show, precedence, point-in-time diff, history, RSoP
gpo\
  GpoSync.ps1              orchestrates a sync; cache, findings, data\gpo*.json
  GpoLdap.ps1              signed/sealed LDAP, GPOs, links, WMI filters, ACLs, USN, replication metadata, notifications
  GpoSysvol.ps1            GPO files from SYSVOL; ADMX/ADML explain catalog
  GpoParsers.ps1           Registry.pol, GptTmpl.inf, audit.csv, scripts, Preferences, gPLink
  GpoPrecedence.ps1        offline precedence and the diffs
  GpoHistory.ps1           history repo: snapshot, commit, point-in-time checkout, per-setting history
  GpoWho.ps1               who/when: replication metadata + event 5136 over RPC
  GpoRsop.ps1              RSoP over WMI/DCOM
  GpoYaml.ps1              YAML writer/reader (no modules)
  Watch-GpoChanges.ps1     LDAP change-notification watcher
  Set-GpoAuditSacl.ps1     the narrow 5136 audit entries (run by you)
  catalog\                 bundled explain text for security settings
tests\Test-Gpo.ps1         offline tests
hardening\
  HardeningChecks.ps1      the 27 read-only checks (shared with hm360)
  HardeningActions.ps1     apply and rollback for each item
web\                       index.html, app.js, newhire.js (New hire pages), style.css, icon.svg
data\                      collector output, hardening journal, GPO cache and default GPO history repo (git-ignored)
```

## Security notes

- In `localhost` mode the server accepts only requests whose Host header is `localhost` or `127.0.0.1`. In `network` mode it also accepts the server's own names and addresses, and every request needs Windows sign-in from a member of `allowedGroups`. Other Host headers get 403, which blocks DNS-rebinding.
- It serves only the files in `web\` and the named JSON files in `data\`.
- **Refresh now** needs a custom request header, so another site can't trigger it from your browser.
- The collectors run as the account that started ad360, or as the `hardening.credentialFile` account for the Hardening and PQC checks. ADSync cmdlets need ADSyncAdmins or ADSyncOperators membership (or local admin).
- Hardening changes need a Domain Admin and only ever happen from `Invoke-Ad360Hardening.ps1`, never from the web page.
- Don't commit `data\`, credential files, certificates or `*.local.json`; `.gitignore` excludes them.


## Roadmap

1. Identity hygiene: UPN suffixes, duplicate proxyAddresses, service accounts in scope, consistency GUID coverage.
2. Exchange Online attributes.
3. AD Certificate Services: CRL expiry, template ACLs, altSecurityIdentities and certificateUserIds (template crypto, ML-DSA and CA keys are already on the Hardening page).
4. AD core health.
5. Tiering and change control.

## Sources

Spencer Alessi, "How to Harden Active Directory to Prevent Cyber Attacks" (offsec.blog) and "7 ways to harden Active Directory" (x.com/techspence, 2026-12-01); Jerry Devore's Microsoft "Active Directory Hardening Series"; KB4520412 / ADV190023; KB5073381 (CVE-2026-20833); NSA PP-26-4956; Microsoft AD CS post-quantum guidance.
