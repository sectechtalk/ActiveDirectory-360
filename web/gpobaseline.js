'use strict';
// GPO baseline page (2026-12-06): the research report "GPO default baseline mapping: research and recommendation",
// added as a page so the plan for the GPO drift module lives next to the app. Static: no data, no request.
// app.js puts it in its views as gpo.
window.Ad360GpoBaseline = (() => {
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  // Cells are trusted HTML written below (code tags, bold); the first column is plain text.
  const rows = (list) => list.map(([k, ...rest]) => `<tr><th scope="row">${esc(k)}</th>${rest.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('');
  const table = (head, list) => `<div class="tbl nh"><table><thead><tr>${head.map((h) => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows(list)}</tbody></table></div>`;
  const c = (t) => `<code>${esc(t)}</code>`;
  const a = (href, label) => `<a href="${href}" target="_blank" rel="noopener">${esc(label)}</a>`;

  // [setting type, where the default lives, documented?, capture from a clean box?]
  const TYPES = [
    ['Administrative Templates (registry-based, Registry.pol)', 'Nowhere. The default is "Not configured": the policy value is absent and the behavior is in Windows code.', 'Prose only, in ADMX help text and the Group Policy Settings Reference spreadsheet. The spreadsheet has no default-value column.', 'Yes, as "absent". The behavior is known only from the help text.'],
    ['Security template: account policies, user rights, security options, restricted groups, services, registry and file ACLs (GptTmpl.inf)', 'Real values in the local security database.', 'Yes, per setting, in the Learn "Default values" tables. Those pages are archived Windows 10-era content and are <b>not updated</b> for Windows 11 24H2/25H2 or Server 2025.', `Yes: ${c('secedit /export /cfg')}`],
    ['Advanced audit policy (audit.csv)', 'Local audit policy.', 'Partly: the Learn audit recommendations table has a "Windows default" column, also older content.', `Yes: ${c('auditpol /backup')} or ${c('auditpol /get /category:* /r')}`],
    ['Default Domain Policy and Default Domain Controllers Policy', 'Generated at DC promotion from templates built into the OS. dcgpofix regenerates them.', 'Per-setting columns on the Learn pages above. KB 833783: dcgpofix does not restore DC security settings to their true original state.', 'Yes: back up both GPOs right after promotion.'],
    ['Preferences, firewall, Defender, MDM/CSP-only settings', 'Various.', 'Mostly not as "defaults".', 'Partly, per feature.'],
  ];
  // [tool or source, what it gives you, why it does not solve it]
  const TOOLS = [
    ['Microsoft Security Compliance Toolkit (baselines for Windows 11 23H2 to 26H2, Server 2016 to 2025)', 'Microsoft\'s recommended values, as GPO backups.', 'Recommended, not default. Covers only the settings Microsoft chose to configure.'],
    ['Policy Analyzer (in the toolkit)', 'Compares GPO backups, local policy and local registry. Can capture a snapshot and compare it later.', 'Only configured settings appear. Confirmed by its author on Tech Community.'],
    ['LGPO.exe', 'Exports and imports the local GPO.', 'On a clean image the local GPO is empty, so it exports nothing useful as a default.'],
    ['Group Policy Settings Reference spreadsheet and ADMX files', 'The complete catalog of Administrative Template settings, registry paths and supported OS.', 'No default values. "Not configured" behavior is only in help text.'],
    ['Learn security policy settings pages', 'Default tables for about 300 security-template settings.', 'Archived, Windows 10-era, no Server 2025 or Windows 11 24H2+ updates, security templates only.'],
    ['CIS Benchmarks', 'A "Default Value" line per recommendation.', 'Only the 400 to 500 settings CIS covers. Prose, not machine-readable. Licensed.'],
    ['DISA STIGs', 'Required values and check text.', 'No systematic default field.'],
    ['GPOZaurr (Evotec)', 'Inventory and health of configured GPOs: empty, unlinked, version mismatches, permissions.', 'No OS default baseline.'],
    ['Netwrix Auditor, Quest GPOADmin and Change Auditor, ManageEngine ADAudit Plus', 'Who, what and when for GPO changes, before and after values, GPO version control.', 'Track changes to GPOs, not drift from OS defaults. None ship a default baseline.'],
    ['Microsoft AGPM', 'GPO version control and change workflow.', 'Part of MDOP, whose support ended April 2026. Do not build on it.'],
  ];
  // [step, what to do]
  const BASELINE = [
    ['Golden captures', `In the lab, build clean VMs for each exact build in use: Windows 11 (current GA), Server 2022 member, Server 2025 member, and a fresh Server 2025 DC in a throwaway forest. On each, before joining or applying any GPO, store: ${c('secedit /export /cfg')}, ${c('auditpol /backup')}, ${c('reg export')} of ${c('HKLM\\SOFTWARE\\Policies')}, ${c('HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies')} and the HKCU equivalents, and a Policy Analyzer local-policy snapshot. Capture again after each feature update.`],
    ['Fresh AD defaults', 'Right after promoting the throwaway DC, back up the Default Domain Policy and the Default Domain Controllers Policy (a GPMC backup, which includes GptTmpl.inf and the AD attributes). That backup is the AD default baseline for that OS version.'],
    ['Catalog layer', 'Parse the ADMX and ADML files from the central store to name every registry policy, and mark it "Not configured (OS default)" when absent. Attach the help text so a reviewer sees what the default behavior is.'],
    ['Target layer', 'Import the Security Compliance Toolkit baseline GPO backups (and CIS or STIG, if licensed) as the target, kept separate from the default.'],
    ['Collection without WinRM', `Read GPOs from AD over LDAP and from ${c('\\\\domain\\SYSVOL')} over SMB, from the non-domain-joined collector with run-time credentials. Endpoint local state needs a local collector (a scheduled task that writes exports to a share), not remoting.`],
  ];
  // [question, how to answer it]
  const ATTRIBUTION = [
    ['Who and when (AD)', `Enable <b>Audit Directory Service Changes</b> on the DCs and add a SACL on ${c('CN=Policies,CN=System')}. Collect <b>5136</b> (attribute modified: ${c('versionNumber')}, ${c('gPCMachineExtensionNames')}, ${c('gPCUserExtensionNames')}, ${c('displayName')}, ${c('nTSecurityDescriptor')}), <b>5137</b> (GPO created) and <b>5141</b> (GPO deleted). Also audit the OUs and the domain root so 5136 catches ${c('gPLink')} and ${c('gPOptions')} changes (link, enforce, block inheritance). 5136 says who touched which GPO GUID, not which setting.`],
    ['Who wrote files (SYSVOL)', `Enable object-access auditing with a SACL on ${c('SYSVOL\\domain\\Policies')} and collect <b>4663</b> on the DC where the edit happened (GPMC edits target the PDC emulator by default). This catches direct SYSVOL edits that bypass GPMC.`],
    ['What changed (diff)', `Poll each GPO's ${c('versionNumber')} (AD) and ${c('GPT.INI')} version (SYSVOL). The user version is the high 16 bits and the computer version the low 16 bits. When either goes up, snapshot the GPO (GptTmpl.inf, Registry.pol, audit.csv, Preferences XML) and diff it against the last snapshot. An AD and SYSVOL version mismatch means a replication problem or an out-of-band edit: flag it.`],
    ['Endpoint drift not caused by GPO', '<b>4719</b> (audit policy changed), <b>4739</b> (domain policy changed), <b>4657</b> (registry value modified, needs SACLs on the policy keys) or Sysmon event 13, plus the Group Policy Operational log to confirm when GPO last applied. A local value that differs from RSoP with no GPO change behind it was changed locally, by a script or by MDM.'],
  ];
  const SOURCES = [
    ['https://techcommunity.microsoft.com/discussions/security-baselines/policy-analyzer---compare-all-settings/3858315/replies/3858882', 'Policy Analyzer: compare all settings (Tech Community, answer by Aaron Margosis)'],
    ['https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/security-compliance-toolkit-10', 'Microsoft Security Compliance Toolkit'],
    ['https://techcommunity.microsoft.com/blog/microsoft-security-baselines/security-baseline-for-windows-server-2025-version-2506/4426431', 'Security baseline for Windows Server 2025, version 2506'],
    ['https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/minimum-password-length', 'Minimum password length (example default values table)'],
    ['https://www.microsoft.com/download/details.aspx?id=106255', 'Group Policy Settings Reference spreadsheet'],
    ['https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dcgpofix', 'dcgpofix'],
    ['https://support.microsoft.com/kb/833783', 'KB 833783: dcgpofix does not restore DC security settings'],
    ['https://www.github.com/EvotecIT/GPOZaurr', 'GPOZaurr'],
    ['https://learn.microsoft.com/en-us/archive/technet-wiki/37596.group-policy-how-to-detect-modifications-using-security-log-events', 'Detect GPO modifications with security log events'],
    ['https://learn.microsoft.com/en-nz/archive/blogs/canberrapfe/auditing-group-policy-changes', 'Auditing Group Policy changes (Microsoft PFE)'],
    ['https://learn.microsoft.com/sv-se/archive/blogs/poshchap/use-powershell-to-decipher-gpo-version-information', 'Use PowerShell to decipher GPO version information'],
    ['https://manageengine.com/products/active-directory-audit/how-to/audit-group-policy-changes.html', 'ManageEngine: audit Group Policy changes'],
    ['https://support.quest.com/technical-documents/gpoadmin/5.18/user-guide/38', 'Quest GPOADmin user guide'],
  ];

  function page() {
    return `<div class="card nh-lead">
        <p style="margin:0"><b>No tool or document maps every default.</b> No Microsoft or third-party tool, free or commercial, completely maps the default value of every Group Policy and security setting for a clean Windows 11 image, Windows Server 2022 and 2025, and a fresh AD deployment. No single authoritative document does either.</p>
        <p style="margin:.7em 0">What exists is partial: per-setting default tables for security-template settings (archived Windows 10-era Learn pages), a "Default Value" line in CIS benchmarks for the settings CIS covers, a catalog of every Administrative Template setting with no default column, and Policy Analyzer, which can snapshot local policy but only compares settings that are configured.</p>
        <p style="margin:.7em 0 0">The reason: most of the 4,000+ Administrative Template settings default to <b>"Not configured"</b>. The policy registry value is absent and Windows decides the behavior in code, described only in help text, and it changes between builds.</p>
      </div>
      <p class="muted">Research behind the GPO drift module (what changed from baseline, and who or what changed it). Researched 2026-12-06. This page is reference only and reads nothing.</p>
      <h2>What "default" means, by setting type</h2>
      ${table(['Setting type', 'Where the default lives', 'Documented?', 'Capture it from a clean box?'], TYPES)}
      <p class="note">Microsoft has changed real defaults in recent builds (for example SMB signing required by default in Windows 11 24H2 and Server 2025), and no published default table reflects them. Only a capture from a clean install of the exact build can be trusted.</p>
      <h2>Tool by tool</h2>
      ${table(['Tool or source', 'What it gives you', 'Why it does not solve it'], TOOLS)}
      <h2>How the drift module gets its baseline</h2>
      <p class="muted">Capture defaults from clean builds and use published sources only to label them. Each setting has three states: <b>Default</b> (captured), <b>Target</b> (Microsoft baseline or our hardening) and <b>Actual</b> (current).</p>
      ${table(['Step', 'What to do'], BASELINE)}
      <h2>How to attribute changes</h2>
      <p class="muted">No single source gives both who and which setting. Correlate these.</p>
      ${table(['Question', 'How to answer it'], ATTRIBUTION)}
      <h2>Where it lives</h2>
      <div class="card"><p style="margin-top:0">This research led to the ad360 <b>gpo\\</b> module: a full pull of every GPO, link, WMI filter and permission, LDAP change notifications with a USN checkpoint, precedence, a git history repo, and who-changed from replication metadata plus event 5136. Run ${c('.\\Invoke-Ad360Gpo.ps1')} for status and the last changes; README.md has the full command list.</p>
        <p style="margin-bottom:0">The audit design that was approved is narrower than the attribution table above: <b>no SYSVOL file auditing (4663)</b>. SACLs go only on the groupPolicyContainer attributes, ${c('gPLink')}/${c('gPOptions')} and WMI filters (${c('msWMI-Som')}), set by ${c('.\\gpo\\Set-GpoAuditSacl.ps1')}. Clean baseline VMs (Windows Server 2025, Windows Server 2022 and Windows 11) hold the captured defaults.</p></div>
      <h2>Sources</h2>
      <div class="card"><ul style="margin:0">${SOURCES.map(([u, t]) => `<li>${a(u, t)}</li>`).join('')}</ul></div>`;
  }

  return { page };
})();
