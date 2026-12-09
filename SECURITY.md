# Security policy

## Status

Active Directory 360 is published as-is under the MIT license. It is not actively maintained: there is no support
promise, no release schedule and no guarantee that a reported issue will be fixed. If you run it, you own its updates.

## Reporting a problem

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability") rather than a
public issue. Expect a best-effort answer only.

## What was checked before release

Every public copy is exported from a private repository only after these checks pass on the exact commit:

- Secrets: Gitleaks over the whole git history.
- Dependencies: OSV-Scanner (there are no package-manager dependencies; GitHub Actions are pinned to commit SHAs and
  Dependabot proposes updates).
- Code: Semgrep CE and PSScriptAnalyzer (errors block), plus CodeQL on this public copy for the web page and the
  workflows.
- Workflows: zizmor for GitHub Actions mistakes.
- The offline test suite (`tests/Test-Gpo.ps1`).
- A scrub that stops the export on lab computer names, domains, tenant ids, private IP addresses or anything that looks
  like a secret.

"No known vulnerabilities" means none of the checks above found an open issue on the export date. It is not a promise
that none exist.

## Design limits you should know

- It is a tool for a domain administrator's own lab or a test forest. Run it on an internal network only.
- The collectors and the web page are read-only. Changes to AD (hardening items, the GPO audit entries) are made only by
  `Invoke-Ad360Hardening.ps1` and `gpo\Set-GpoAuditSacl.ps1`, only with `-Apply` or `-Rollback`, one item at a time,
  with a confirmation, a journal and a rollback. Preview first, in a test forest.
- The web server speaks plain HTTP. In `localhost` mode it answers only on `localhost`; in `network` mode every request
  needs Windows sign-in from a member of `allowedGroups`. Keep the firewall rule limited to your admin subnet.
- No PowerShell remoting or WinRM is used. Credentials passed with `-Credential` stay in memory; a credential file for
  unattended runs is DPAPI-protected and must stay in the git-ignored `data\` folder.
- Microsoft Graph is used with read-only scopes and `GET` requests only. The token is never written to disk.
