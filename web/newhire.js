'use strict';
// NEW HIRE section (2026-12-05: every 360 app opens its rail with the same NEW HIRE section: Start here, Project
// setup, Feature requests; "start new with this section and we'll fold existing content into it later").
// Static pages: no data, no request. app.js puts them in its views as start, setup and feedback.
window.Ad360NewHire = (() => {
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const rows = (list) => list.map(([k, ...rest]) => `<tr><th scope="row">${esc(k)}</th>${rest.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('');
  const table = (head, list) => `<div class="tbl nh"><table><thead><tr>${head.map((h) => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows(list)}</tbody></table></div>`;
  const cmd = (t) => `<code class="cmd">${esc(t)}</code>`;
  const link = (tab, label) => `<a href="#${tab}">${esc(label)}</a>`;

  // [step, what to do]
  const FIRST_HOUR = [
    ['Read the Overview', `${link('overview', 'Overview')} puts a status tile on each sync engine and lists every finding, worst first.`],
    ['Learn the directory', `${link('ad', 'AD layout')} shows the forest, functional levels, FSMO holders, sites, domain controllers, replication and the OU tree.`],
    ['See how sync works here', `${link('connect', 'Connect Sync')} and ${link('cloud', 'Cloud Sync')} show each engine's health. ${link('compare', 'Sync comparison')} explains how the two differ.`],
    ['Check who owns what', `${link('overlap', 'Scope overlap')} shows the OUs both engines claim. ${link('expected', 'Expected sync')} says what should happen to each object.`],
    ['Read the hardening list', `${link('hardening', 'Hardening')} lists each AD hardening item, its current state, and what would change. Nothing on that page changes AD.`],
    ['Set up your copy', `${link('setup', 'Project setup')} says how ad360 runs, the update command and what each part needs.`],
    ['Ask for something', `${link('feedback', 'Feature requests')} files a ticket in Remediation 360 with Active Directory 360 already picked.`],
  ];
  // [section, what it is for]
  const SECTIONS = [
    ['New hire', 'Start here, Project setup, Feature requests.'],
    ['Directory', 'Overview, AD layout (forest, domains, sites, DCs, FSMO, replication, OU tree) and Hardening checks.'],
    ['Sync', 'Entra Connect Sync, Entra Cloud Sync, scope overlap between them, expected sync per object, sync rules and the side-by-side comparison.'],
  ];
  const WORDS = 'forest, domain, domain controller (DC), FSMO, replication, OU, SYSVOL, GPO, Entra Connect Sync, Entra Cloud Sync, connector space, staging mode, provisioning job, quarantine, Tier 0, krbtgt, LAPS.';

  // [to do this, run this]: Windows PowerShell 5.1, elevated, on SYNC01 (the Connect Sync and Cloud Sync agent server).
  const RUN = [
    ['Start it', cmd('cd C:\\src\\ad360; .\\Start-Ad360.ps1 -SignIn')],
    ['Open it', 'http://localhost:8360 on SYNC01. From the lab network: http://sync01.contoso.example:8360 (network mode, Windows sign-in, Domain Admins only).'],
    ['After a merge', `Press Ctrl+C in the ad360 window, then ${cmd('cd C:\\src\\ad360; git pull; .\\Start-Ad360.ps1 -SignIn')}`],
    ['Collect once, no web server', cmd('.\\Invoke-Ad360Collect.ps1')],
    ['List hardening items (read-only)', cmd('.\\Invoke-Ad360Hardening.ps1')],
    ['Preview one hardening item', cmd('.\\Invoke-Ad360Hardening.ps1 -Id ldap-signing')],
  ];
  // [part, needs]
  const NEEDS = [
    ['The app', 'Windows PowerShell 5.1 and a browser. Nothing to install: the web server is HttpListener and the page is static. config.json sets the port (8360), refresh interval, domain and tenant.'],
    ['AD layout', 'The RSAT ActiveDirectory module and a domain account. Reads go over LDAP; nothing is written.'],
    ['Connect Sync', 'The ADSync module on this server and membership in ADSyncAdmins or ADSyncOperators (or local admin).'],
    ['Cloud Sync', 'The provisioning agent on this server. For job status, quarantine and scope: start with -SignIn as a Hybrid Identity Administrator (read scopes only). Provisioning logs need Entra ID P1.'],
    ['Hardening checks', 'Reads over LDAP, SMB (445) and WMI. hardening.server and hardening.credentialFile in config.json when run from outside the domain. Changes only through Invoke-Ad360Hardening.ps1, one item at a time, with a journal and rollback.'],
    ['Network mode', 'listen: "network" in config.json, an inbound firewall rule for TCP 8360 limited to the lab subnet, and membership in allowedGroups.'],
  ];

  const FEEDBACK_URL = 'http://localhost:3660/#feedback/Active%20Directory%20360';

  function start() {
    return `<div class="card nh-lead"><p><b>Welcome to Active Directory 360.</b> ad360 shows the layout, health and hardening of the on-premises Active Directory, and how Entra Connect Sync and Entra Cloud Sync carry it to Entra ID, in one place. Every collector is read-only. Hardening changes are made only from the console, one item at a time.</p></div>
      <h2>Your first hour</h2>
      ${table(['Step', 'What to do'], FIRST_HOUR)}
      <h2>What each section is for</h2>
      ${table(['Section', 'What it is for'], SECTIONS)}
      <h2>Words you will hear</h2>
      <div class="card"><p style="margin:0">${esc(WORDS)}</p></div>`;
  }

  function setup() {
    return `<h2>Run it</h2>
      <p class="muted">ad360 runs on SYNC01, the Connect Sync and Cloud Sync agent server, in an elevated Windows PowerShell 5.1 window. The collectors run every 60 seconds and the page refreshes every 5.</p>
      ${table(['To do this', 'Run this'], RUN)}
      <h2>What each part needs</h2>
      ${table(['Part', 'Needs'], NEEDS)}
      <p class="note">The full details are in README.md. Collector output goes to data\\ and is never committed.</p>`;
  }

  function feedback() {
    return `<div class="card">
        <p style="margin-top:0">Ask for a feature or report a bug in ad360. This opens Remediation 360's ticket form in a new tab with <b>Active Directory 360</b> already picked. It is filed as a Remediation 360 change request with your own sign-in; no role or PIM is needed.</p>
        <p><a class="btn" href="${FEEDBACK_URL}" target="_blank" rel="noopener">Open the Remediation 360 ticket form</a></p>
        <p class="note" style="margin-bottom:0">Remediation 360 runs at localhost:3660 on its host, so open this from a browser there.</p>
      </div>`;
  }

  return { start, setup, feedback };
})();
