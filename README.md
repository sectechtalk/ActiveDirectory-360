# Active Directory 360

A dashboard and hardening console for an Active Directory lab or test forest, written in Windows PowerShell 5.1 with a
static web page. It shows the AD layout, a live monitor for Microsoft Entra Connect Sync, the state of 27 AD hardening
items, Group Policy with full change history, and post-quantum (PQC) readiness. Hardening fixes are applied from the
command line, one item at a time, with a preview, a journal and a rollback.

> **Status:** published as-is under the MIT license and not actively maintained. Read [SECURITY.md](SECURITY.md) before
> you run it. Try it in a test forest first.

- **Read-only by default.** Every collector and the web page only read. AD changes happen only in
  `Invoke-Ad360Hardening.ps1` and `gpo\Set-GpoAuditSacl.ps1`, and only with `-Apply` or `-Rollback`.
- **No remoting.** It never uses PowerShell remoting (WinRM). It uses LDAP (signed and sealed), SMB and RPC/DCOM. See
  [How it reaches AD](#how-it-reaches-ad).
- **Nothing to install** beyond the RSAT ActiveDirectory module, the ADSync module on the Connect Sync server (for the
  sync pages), Git for Windows (for the GPO history) and, optionally, `Microsoft.Graph.Authentication`.

The examples use the fictional domain `contoso.example` (NetBIOS `CONTOSO`), a Connect Sync server `SYNC01`, a
domain controller `dc01.contoso.example` and an admin workstation `ADMIN01` that is not joined to the domain.

## Get started

1. Clone the repo, for example to `C:\src\activedirectory-360`.
2. Edit `config.json`: `domain`, `tenantId`, `allowedGroups`, the two Connect Sync connector names and
   `cloudSync.assumedScopeContainers`. Keep machine-specific overrides out of git (`*.local.json` and `data\` are
   ignored).
3. Run the offline tests once: `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Gpo.ps1`.
4. Start the console (below).

"Windows PowerShell 5.1" is `powershell.exe`; "PowerShell 7" is `pwsh.exe`. "Elevated" means **Run as administrator**.

| Task | Where | Shell | Command |
|---|---|---|---|
| Start the console (web page) | the Connect Sync server | Windows PowerShell 5.1, elevated | `.\Start-Ad360.ps1 -SignIn` |
| Collect once, no web server | the Connect Sync server | Windows PowerShell 5.1, elevated | `.\Invoke-Ad360Collect.ps1` |
| Preview hardening items | any domain machine, or a non-domain machine with `-Server`/`-Credential` | Windows PowerShell 5.1, elevated | `.\Invoke-Ad360Hardening.ps1` |
| Apply or roll back one hardening item | same, as a Domain Admin | Windows PowerShell 5.1, elevated | `.\Invoke-Ad360Hardening.ps1 -Id <id> -Apply` / `-Rollback` |
| GPO status, sync, precedence, diff, history | same | Windows PowerShell 5.1, not elevated | `.\Invoke-Ad360Gpo.ps1 ...` |
| Add the GPO audit entries (once) | same, as a Domain Admin | Windows PowerShell 5.1, elevated | `.\gpo\Set-GpoAuditSacl.ps1 -Apply` |
| Offline tests | any Windows machine | Windows PowerShell 5.1 or PowerShell 7 | `.\tests\Test-Gpo.ps1` |

### Start the console

```powershell
cd C:\src\activedirectory-360
.\Start-Ad360.ps1 -SignIn
```

This starts the web server on port 8360 and opens http://localhost:8360/. Starting it from PowerShell 7 also works: the
script relaunches itself in Windows PowerShell 5.1, because the ADSync module only loads there. Leave the window open.

| Switch | Effect |
|---|---|
| `-SignIn` | Signs in to Microsoft Graph with read-only scopes (see [Graph permissions](#graph-permissions)). Without it everything else still works |
| `-NoBrowser` | Don't open the page |
| `-Port <n>` | Override `port` from `config.json` |

`Start-Ad360.ps1` runs the collectors every 60 seconds (the Hardening and PQC checks every 15 minutes), the GPO change
watcher, and the web server. The page polls every 5 seconds; **Refresh now** starts a collection at once. Results land
in `data\*.json` (git-ignored; never commit scan output).

## Access and sign-in

`config.json` `"listen"` decides who can reach the page:

| `listen` | Binds to | Who gets in |
|---|---|---|
| `localhost` (default when the key is missing) | `http://localhost:<port>/` | Anyone on that machine |
| `network` | `http://+:<port>/` | Windows sign-in (Kerberos or NTLM) from a member of a group in `allowedGroups`; if the list is empty, `BUILTIN\Administrators` |

Network mode needs an inbound firewall rule. Keep it to your admin subnet and the Domain profile:

```powershell
New-NetFirewallRule -DisplayName 'ad360 (TCP 8360)' -Direction Inbound -Protocol TCP -LocalPort 8360 -RemoteAddress LocalSubnet -Profile Domain -Action Allow
```

Traffic is **plain HTTP**: use it on an internal network only.

## Pages

| Section | Page | Contents |
|---|---|---|
| New hire | Start here, Project setup, Feature requests | A first-hour walk-through and how each part runs |
| Directory | Overview | Status tiles per area, then every finding sorted worst first |
| Directory | AD layout | Functional levels, schema, UPN suffixes, Recycle Bin, FSMO, sites and links, DCs, replication, object counts, OU tree |
| Directory | Hardening | The 27 items: current state, target, readiness evidence, what a fix would change, and the exact commands to preview, apply and roll back. The page changes nothing |
| Directory | PQC readiness | DC readiness, weak-algorithm certificate sign-ins and the NSA CNSA 2.0 deadline countdown |
| Directory | GPO baseline | Research on mapping default GPO settings and the audit design |
| Sync | Connect Sync | Staging mode, scheduler, runs per connector, export counts, pending exports, scope, errors, rules, delete threshold, Connect Health agent |
| Sync | Cloud Sync | Agent services and events and, from Graph, each provisioning job's status and scope |
| Sync | Scope overlap | Objects both sync engines would claim |
| Sync | Expected sync | Every AD user, group, contact, computer and gMSA with what Connect Sync plans for it and, with Graph, whether it is in Entra |
| Sync | Sync rules, Sync comparison | Every Connect Sync rule, and a Connect Sync vs. Cloud Sync feature table |

Pin any page or section with its star (☆); favorites are kept in your browser's local storage.

## Hardening

| Category | Items |
|---|---|
| Network protocols | `llmnr`, `netbios`, `smbv1`, `smb-signing`, `tls-legacy` |
| Domain controllers | `ldap-signing`, `ldap-channel-binding`, `spooler-dc` |
| Authentication | `ntlmv1`, `kerberos-aes` |
| Credentials | `asrep-roast`, `passwd-notreqd`, `password-policy`, `laps`, `krbtgt` |
| Privileged access | `kerberoastable-admins`, `protected-users`, `sensitive-admins`, `unconstrained-delegation`, `machine-account-quota`, `pre2000-compat`, `privileged-groups` |
| Recovery | `recycle-bin` |
| Certificate Services | `adcs-esc1`, `adcs-template-crypto`, `adcs-pqc-templates`, `adcs-ca-crypto` |

Readiness evidence comes from the DCs' logs, for example unsigned LDAP binds (event 2887), NTLMv1 logons and RC4
tickets. `hardening\HardeningChecks.ps1` is self-contained, so another tool can run the same read-only checks.

```powershell
.\Invoke-Ad360Hardening.ps1                                    # list items and status
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing                   # preview one item
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing -Apply -WhatIf    # dry run
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing -Apply            # asks once, journals, re-checks
.\Invoke-Ad360Hardening.ps1 -Id protected-users -Apply -Targets adm-alex
.\Invoke-Ad360Hardening.ps1 -Id ldap-signing -Rollback
```

- One confirmation per item. Items whose readiness is *blocked* are refused unless you add `-Force`.
- Per-object items with a warning (break-glass admin, service accounts, Authenticated Users) are skipped unless named
  with `-Targets`.
- Every change is journaled in `data\hardening-journal\` with the previous values, then the item is re-checked.
- Machine settings go into one GPO per item, named "ad360 Hardening - ...", linked at order 1. Rollback removes the GPO
  and writes back the recorded registry values.
- **Not reversible:** AD Recycle Bin, the LAPS schema extension and a krbtgt reset.

The Certificate Services items follow NSA CNSA 2.0 guidance and Microsoft's AD CS post-quantum guidance:
`adcs-template-crypto` moves published templates to CNG with RSA 3072+ or P-384 and SHA-256+, `adcs-pqc-templates`
creates ML-DSA twins on an ML-DSA CA (never superseding classical templates), and `adcs-ca-crypto` lists the manual
certutil steps for weak CA keys.

## Group Policy tracking

The `gpo\` module keeps a full, read-only picture of Group Policy and a git history of every change.

- **No polling.** One full pull at first start (GPOs, links, Block Inheritance, WMI filters, permissions over LDAP, and
  each GPO's SYSVOL files), then LDAP change notifications from the DC. Only changed GPOs are re-read.
- **Every setting** from `Registry.pol`, `GptTmpl.inf`, `audit.csv`, scripts and Group Policy Preferences as one
  entry. A Preferences `cpassword` is never stored; the GPO is flagged instead (MS14-025).
- **Who changed it**, from `msDS-ReplAttributeMetaData` plus event 5136 in the DC's Security log. That needs narrow
  audit entries, which you add yourself once with `.\gpo\Set-GpoAuditSacl.ps1 -Apply` (preview without `-Apply`).
- **History repo.** Each change is one commit in `data\gpo-history` (author = who made the change), optionally pushed
  to a private remote (`gpo.historyRemote`).
- **Precedence and diffs.** Which GPOs apply to a container, user or computer and which wins each setting (link order,
  enforced, Block Inheritance, security and WMI filtering, loopback), and the effective result at any past date.

```powershell
.\Invoke-Ad360Gpo.ps1                                                       # status and the last 10 changes
.\Invoke-Ad360Gpo.ps1 -Sync [-Full]
.\Invoke-Ad360Gpo.ps1 -Show -Gpo 'Default Domain Policy'
.\Invoke-Ad360Gpo.ps1 -Precedence -Target 'OU=Servers,DC=contoso,DC=example'
.\Invoke-Ad360Gpo.ps1 -Precedence -Target SYNC01 -Setting LmCompatibilityLevel
.\Invoke-Ad360Gpo.ps1 -Diff -At '2026-12-01' -Target 'OU=Servers,DC=contoso,DC=example'
.\Invoke-Ad360Gpo.ps1 -History -Gpo 'Default Domain Policy' -Setting MinimumPasswordLength
.\Invoke-Ad360Gpo.ps1 -Rsop -Computer SYNC01
```

Add `-OutFile <file>.yaml` to save any result as YAML.

## Running from outside the domain

Everything except the Connect Sync pages can run from a machine that is not joined to the domain. Pass a DC and a
credential at run time; nothing is stored in the repo:

```powershell
.\Invoke-Ad360Hardening.ps1 -Server dc01.contoso.example -Credential (Get-Credential CONTOSO\<admin>)
.\Invoke-Ad360Gpo.ps1 -Sync -Server dc01.contoso.example -Credential (Get-Credential CONTOSO\<admin>)
```

For unattended collectors, set `hardening.server` and `hardening.credentialFile` (and optionally `gpo.server`,
`gpo.credentialFile`) in `config.json`. Make the credential file on the same machine, as the Windows user that runs the
console: `Get-Credential CONTOSO\<admin> | Export-Clixml .\data\admin.cred`. DPAPI means only that user on that
machine can read it. Never commit it.

## How it reaches AD

| What | How |
|---|---|
| Directory reads and writes | RSAT ActiveDirectory module and LDAP with signing and sealing |
| GPOs | SYSVOL on the PDC over SMB |
| Machine settings and services | Remote registry and `sc.exe` over SMB (TCP 445) |
| GPO change notifications | LDAP change notification control (signed and sealed) |
| RSoP for one machine | WMI over DCOM, on demand only |
| DC event logs | Remote Event Log RPC, or WMI when the firewall blocks it (the Security log is then skipped) |
| Connect Sync | ADSync module and the Application log on the Connect Sync server |
| Entra | Microsoft Graph `GET` requests only |

## Graph permissions

`-SignIn` (`cloudSync.graphMode: "delegated"`) requests only read scopes: `Synchronization.Read.All`,
`Application.Read.All`, `Organization.Read.All`, `AuditLog.Read.All`, `User.Read.All` and `Group.Read.All`. For
unattended runs, register an app with the same **application** permissions and a certificate, then set
`"cloudSync": { "graphMode": "certificate", "clientId": "<app id>", "certificateThumbprint": "<thumbprint>" }`. The
token stays in memory and is never written to disk.

## Configuration (`config.json`)

| Key | Meaning |
|---|---|
| `port`, `listen`, `allowedGroups` | Web server port (8360), `localhost` or `network`, and who may sign in |
| `refreshSeconds` | Collector interval |
| `domain`, `tenantId` | Target domain and Entra tenant |
| `connectSync.adConnectorName`, `connectSync.aadConnectorName`, `connectSync.overdueGraceMinutes` | Connect Sync connector names and how late a cycle may be |
| `hardening.refreshMinutes`, `hardening.probeMembers`, `hardening.eventDays` | Hardening re-check interval, also probe member machines, days of DC events used as evidence |
| `hardening.server`, `hardening.credentialFile` | DC and DPAPI credential file for running from outside the domain |
| `gpo.*` | GPO tracking: watcher, server and credential, history path and remote, resync and debounce timers, Security-log lookup, ADML language |
| `cloudSync.graphMode`, `cloudSync.assumedScopeContainers` | `delegated`, `certificate` or `none`; the Cloud Sync scope to assume without Graph |

## Security notes

- In `localhost` mode the server accepts only requests whose Host header is `localhost` or `127.0.0.1`; in `network`
  mode also the server's own names and addresses. Other Host headers get 403, which blocks DNS rebinding.
- It serves only the files in `web\` and the named JSON files in `data\`.
- **Refresh now** needs a custom request header, so another site can't trigger it from your browser.
- Hardening changes need a Domain Admin and only ever happen from `Invoke-Ad360Hardening.ps1`, never from the web page.
- Don't commit `data\`, credential files, certificates or `*.local.json`; `.gitignore` excludes them.

## Layout

```
Start-Ad360.ps1            web server (HttpListener) + collection timer
Invoke-Ad360Collect.ps1    runs the collectors, writes data\summary.json
Invoke-Ad360Hardening.ps1  preview, apply and roll back hardening items
Invoke-Ad360Gpo.ps1        GPO status, sync, show, precedence, point-in-time diff, history, RSoP
collectors\                AD layout, Connect Sync, Cloud Sync, scope overlap, expected sync, hardening, PQC, GPO
gpo\                       LDAP, SYSVOL, parsers, precedence, history repo, who-changed, RSoP, YAML, watcher, audit SACL
hardening\                 the 27 read-only checks and their apply/rollback actions
web\                       the static page
tests\Test-Gpo.ps1         offline tests (no AD needed)
data\                      output, journals and the GPO history repo (git-ignored)
```

## Sources

Spencer Alessi, "How to Harden Active Directory to Prevent Cyber Attacks" (offsec.blog); Jerry Devore's Microsoft
"Active Directory Hardening Series"; KB4520412 / ADV190023; KB5073381 (CVE-2026-20833); NSA PP-26-4956; Microsoft AD CS
post-quantum guidance.

## License

MIT. See [LICENSE](LICENSE).
