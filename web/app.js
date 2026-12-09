'use strict';
(() => {
  const parseHash = () => { const [t, s] = location.hash.replace('#', '').split('/'); return { tab: t || 'overview', sec: s || '' }; };
  const state = { tab: parseHash().tab, data: {}, status: null, stamp: '' };
  // Rail sections (2026-12-05, the 360 rail standard): uppercase headers, slightly larger than their page links, each
  // one collapsible. NEW HIRE comes first in every 360 app.
  const GROUPS = ['New hire', 'Directory', 'Sync'];
  const PAGES = [
    { tab: 'start', label: 'Start here', ico: '★', group: 'New hire' },
    { tab: 'setup', label: 'Project setup', ico: '⚒', group: 'New hire' },
    { tab: 'feedback', label: 'Feature requests', ico: '✎', group: 'New hire' },
    { tab: 'overview', label: 'Overview', ico: '◎', group: 'Directory' },
    { tab: 'ad', label: 'AD layout', ico: '▤', data: 'ad-layout', group: 'Directory' },
    { tab: 'hardening', label: 'Hardening', ico: '⛨', data: 'hardening', group: 'Directory' },
    { tab: 'pqc', label: 'PQC readiness', ico: '⚛', data: 'pqc', group: 'Directory' },
    { tab: 'gpo', label: 'GPO baseline', ico: '▦', group: 'Directory' },
    { tab: 'connect', label: 'Connect Sync', ico: '⇄', data: 'connect-sync', group: 'Sync' },
    { tab: 'cloud', label: 'Cloud Sync', ico: '☁', data: 'cloud-sync', group: 'Sync' },
    { tab: 'overlap', label: 'Scope overlap', ico: '◑', data: 'overlap', group: 'Sync' },
    { tab: 'expected', label: 'Expected sync', ico: '☰', data: 'sync-expected', group: 'Sync' },
    { tab: 'rules', label: 'Sync rules', ico: '⚙', group: 'Sync' },
    { tab: 'compare', label: 'Sync comparison', ico: '⚖', group: 'Sync' },
  ];
  // Reference table supplied by the owner (2026-12-03), kept word for word.
  const SYNC_COMPARISON = [
    ['Where it runs', 'A full sync engine on your server (with SQL)', 'A lightweight agent; config and engine run in Entra'],
    ['High availability', 'Active plus staging server (manual failover)', 'Several agents active at once, failover is automatic'],
    ['Disconnected or multiple forests', 'Needs network line-of-sight to every forest', 'Yes, an agent in each forest'],
    ['Password hash sync', 'Yes', 'Yes'],
    ['Pass-through auth', 'Yes', 'No'],
    ['Federation (AD FS) setup', 'Yes', 'No'],
    ['Seamless SSO', 'Yes', 'No (use PHS plus Entra join or Kerberos cloud trust)'],
    ['Password writeback', 'Yes', 'Yes'],
    ['Group writeback', 'Yes (legacy v2 is being retired)', 'Yes (cloud to AD security groups)'],
    ['Device writeback and hybrid join setup', 'Yes', 'No'],
    ['Exchange hybrid writeback', 'Yes', 'Yes'],
    ['Directory extensions', 'Yes', 'Yes (limited)'],
    ['Custom sync rules and attribute flows', 'Full rules editor', 'Scoping filters and expression mappings only'],
    ['Very large groups and objects', 'Up to about 250K members per group', 'Group size limits are lower'],
    ['Sync interval', '30 minutes, adjustable', 'About 2 minutes'],
    ['Merging the same user from several forests', 'Yes', 'No'],
  ];
  const pageLabel = (tab) => (PAGES.find((p) => p.tab === tab) || {}).label || tab;
  // Favorites: [{ tab, sec, label }] in localStorage. sec is '' for a whole page, or a section slug.
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { } },
  };
  let favs = store.get('ad360-favorites', []);
  const favKey = (tab, sec) => `${tab}/${sec || ''}`;
  const isFav = (tab, sec) => favs.some((f) => favKey(f.tab, f.sec) === favKey(tab, sec));
  function toggleFav(tab, sec, label) {
    favs = isFav(tab, sec) ? favs.filter((f) => favKey(f.tab, f.sec) !== favKey(tab, sec)) : [...favs, { tab, sec: sec || '', label }];
    store.set('ad360-favorites', favs);
    renderNav(); decorateSections();
  }
  const slug = (t) => t.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48);
  const NAMES = ['summary', 'ad-layout', 'connect-sync', 'cloud-sync', 'overlap', 'sync-expected', 'hardening', 'pqc'];
  const $ = (s) => document.querySelector(s);

  // ---------- helpers ----------
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);
  const pill = (sev, text) => `<span class="pill p-${sev}">${esc(text)}</span>`;
  const sevLabel = { bad: 'Problem', warn: 'Warning', info: 'Info', ok: 'Good' };
  const num = (n) => (n == null ? '–' : Number(n).toLocaleString());
  function ago(iso) {
    if (!iso) return '–';
    const d = new Date(iso); if (isNaN(d)) return esc(iso);
    const s = Math.round((Date.now() - d) / 1000), a = Math.abs(s);
    const f = a < 60 ? `${a}s` : a < 3600 ? `${Math.round(a / 60)} min` : a < 86400 ? `${(a / 3600).toFixed(1)} h` : `${(a / 86400).toFixed(1)} d`;
    return s >= 0 ? `${f} ago` : `in ${f}`;
  }
  function when(iso) {
    if (!iso) return '–';
    const d = new Date(iso); if (isNaN(d)) return esc(iso);
    return `<span title="${esc(d.toISOString())}">${esc(d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }))}</span> <span class="muted">(${ago(iso)})</span>`;
  }
  const yesno = (b, good = true) => (b == null ? '–' : b ? pill(good ? 'ok' : 'warn', 'Yes') : pill(good ? 'muted' : 'ok', 'No'));
  function table(cols, rows, empty = 'Nothing to show') {
    if (!rows.length) return `<div class="card muted">${esc(empty)}</div>`;
    return `<div class="tbl"><table><thead><tr>${cols.map((c) => `<th class="${c.num ? 'num' : ''}">${esc(c.h)}</th>`).join('')}</tr></thead><tbody>${rows
      .map((r) => `<tr>${cols.map((c) => `<td class="${c.num ? 'num' : ''}">${c.f(r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  }
  const findingsHtml = (list, empty = 'No findings.') => {
    list = arr(list);
    if (!list.length) return `<div class="card muted">${esc(empty)}</div>`;
    return `<div class="findings">${list.map((f) => `<div class="finding s-${esc(f.severity)}"><div>${pill(f.severity, sevLabel[f.severity] || f.severity)}</div><div><div class="a">${esc(f.area)}</div><div class="t">${esc(f.title)}</div>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ''}</div></div>`).join('')}</div>`;
  };
  const worst = (list) => { const o = { bad: 0, warn: 1, info: 2, ok: 3 }; return arr(list).reduce((w, f) => (o[f.severity] < o[w] ? f.severity : w), 'ok'); };
  const missing = (what) => `<div class="empty">No ${esc(what)} data yet. The first collection runs when ad360 starts.</div>`;

  // ---------- views ----------
  function overview() {
    const s = state.data.summary, ad = state.data['ad-layout'], cs = state.data['connect-sync'], cl = state.data['cloud-sync'], ov = state.data.overlap;
    if (!s) return missing('summary');
    const tiles = [];
    if (cs) {
      const st = !cs.installed ? ['muted', 'Not installed'] : cs.scheduler?.overdueMinutes > 0 ? ['bad', 'Overdue'] : cs.settings?.stagingMode ? ['info', 'Staging'] : ['ok', 'Active'];
      tiles.push(tile('connect', 'Entra Connect Sync', cs.installed ? `v${cs.settings?.version ?? '?'}` : '–', st,
        cs.installed ? `Last cycle ${ago(cs.lastCycleUtc)} · next ${cs.scheduler?.overdueMinutes > 0 ? `<b class="err">overdue ${cs.scheduler.overdueMinutes} min</b>` : ago(cs.scheduler?.nextRunUtc)}` : '', worst(cs.findings)));
    }
    if (cl) {
      const agent = arr(cl.local?.services)[0];
      const jobs = arr(cl.cloud?.jobs).filter((j) => j.template === 'AD2AADProvisioning');
      const jobState = !cl.cloud?.connected ? ['warn', 'Graph not signed in'] : !jobs.length ? ['muted', 'No job'] : jobs.some((j) => j.quarantine || j.status === 'Quarantine') ? ['bad', 'Quarantine'] : ['ok', jobs.map((j) => j.status).join(', ')];
      tiles.push(tile('cloud', 'Entra Cloud Sync', agent?.installed ? `Agent ${agent.state}` : 'No agent here', jobState,
        agent?.installed ? `v${esc(agent.version)} · ${cl.cloud?.connected ? `last success ${ago(jobs[0]?.lastSuccessUtc)}` : 'job status needs Graph sign-in'}` : '', worst(cl.findings)));
    }
    if (ov) {
      const m = { none: ['ok', 'No overlap'], latent: ['warn', 'Overlap (staged)'], active: ['bad', 'Overlap (live)'], mitigated: ['info', 'Overlap (no-flow)'] }[ov.state] || ['muted', ov.state];
      tiles.push(tile('overlap', 'Scope overlap', `${num(ov.overlappingObjects)} shared`, m, `Cloud Sync scope ${ov.cloudScopeSource === 'graph' ? 'from Graph' : 'assumed from config'}`, worst(ov.findings)));
    }
    if (ad) {
      tiles.push(tile('ad', ad.forest.name, `${arr(ad.domainControllers).length} DC · ${arr(ad.sites).length} site`, ['info', ad.forest.mode.replace('Windows', 'Win')],
        `${num(arr(ad.domains).reduce((a, d) => a + d.counts.users, 0))} users · ${num(arr(ad.domains).reduce((a, d) => a + d.counts.ous, 0))} OUs`, worst(ad.findings)));
    }
    const pq = state.data.pqc;
    if (pq) {
      const dcs = arr(pq.dcs), ready = dcs.filter((d) => d.status === 'ready').length;
      tiles.push(tile('pqc', 'DC post-quantum readiness', `${ready} of ${dcs.length} DCs`, ready === dcs.length && dcs.length ? ['ok', 'Ready'] : ['warn', 'Not ready'],
        dcs.map((d) => `${esc(d.name)}: ${d.kdc ? esc(d.kdc.key) : 'no KDC cert'}, build ${esc(d.build ?? '?')}`).join(' · '), worst(pq.findings)));
    }
    tiles.push(deadlineTile());
    const failing = arr(s.modules).filter((m) => !m.ok);
    return `
      <div class="grid">${tiles.join('')}</div>
      ${failing.length ? `<h2>Collector problems</h2>${table([{ h: 'Module', f: (m) => esc(m.name) }, { h: 'Error', f: (m) => `<span class="err">${esc(m.error)}</span>` }], failing)}` : ''}
      <h2>Findings <span class="muted" style="font-weight:400;font-size:14px">${s.counts.bad} problems · ${s.counts.warn} warnings · ${s.counts.info} info</span></h2>
      ${findingsHtml(s.findings)}`;
  }
  // NSA PP-26-4956 / EO 14412 deadlines, counted live in the browser.
  const PQC_DEADLINES = [{ date: '2030-12-31', short: 'Key establishment' }, { date: '2031-12-31', short: 'Signatures' }];
  const daysTo = (d) => Math.ceil((new Date(`${d}T23:59:59`) - Date.now()) / 86400000);
  function deadlineTile() {
    const [a, b] = PQC_DEADLINES.map((x) => ({ ...x, days: daysTo(x.date) }));
    return tile('pqc', 'NSA post-quantum deadlines', `${num(a.days)} days`, a.days < 365 ? ['bad', 'Under a year'] : a.days < 1095 ? ['warn', 'Under 3 years'] : ['info', 'Countdown'],
      `${esc(a.short)} by 12/31/2030 · ${esc(b.short)} by 12/31/2031 (${num(b.days)} days)`, a.days < 1095 ? 'warn' : 'ok');
  }
  function tile(tab, label, value, st, hint, sev) {
    return `<div class="card tile stripe-${sev}"><a href="#${tab}"><div class="label">${esc(label)}</div><div class="value">${esc(value)} ${pill(st[0], st[1])}</div><div class="hint">${hint}</div></a></div>`;
  }

  function adView() {
    const ad = state.data['ad-layout'];
    if (!ad) return missing('AD layout');
    const f = ad.forest, ov = state.data.overlap;
    const cloudDns = arr(ov?.containers).map((c) => c.container.toLowerCase());
    const overlapDns = arr(ov?.containers).filter((c) => c.inConnectScope).map((c) => c.container.toLowerCase());
    const fsmoRows = [
      { role: 'Schema master', scope: 'Forest', holder: f.fsmo.schema },
      { role: 'Domain naming master', scope: 'Forest', holder: f.fsmo.domainNaming },
      ...arr(ad.domains).flatMap((d) => [
        { role: 'PDC emulator', scope: d.name, holder: d.fsmo.pdc },
        { role: 'RID master', scope: d.name, holder: d.fsmo.rid },
        { role: 'Infrastructure master', scope: d.name, holder: d.fsmo.infrastructure },
      ]),
    ];
    const domains = arr(ad.domains).map((d) => {
      const c = d.counts;
      return `
        <h2>Domain ${esc(d.name)} <span class="muted" style="font-weight:400;font-size:14px">${esc(d.netbios)} · ${esc(d.mode)}</span></h2>
        <div class="grid">
          ${countTile('Users', c.users, `${num(c.usersEnabled)} enabled · ${num(c.usersDisabled)} disabled`)}
          ${countTile('Stale users', c.usersStale90d, 'Enabled, no logon in 90 days')}
          ${countTile('Groups', c.groups, `${num(c.adminCount)} accounts with adminCount=1`)}
          ${countTile('Computers', c.computers, '')}
          ${countTile('OUs', c.ous, `${num(c.contacts)} contacts · ${num(c.gmsas)} gMSAs`)}
        </div>
        <h3 style="margin-top:20px">OU tree</h3>
        <div class="card tree">${ouTree(d, cloudDns, overlapDns)}</div>
        ${arr(d.replication).length ? `<h3 style="margin-top:20px">Replication</h3>${table([
          { h: 'DC', f: (r) => esc(r.server) }, { h: 'Partner', f: (r) => esc(r.partner) }, { h: 'Partition', f: (r) => `<span class="mono">${esc(r.partition)}</span>` },
          { h: 'Last success', f: (r) => when(r.lastSuccess) }, { h: 'Failures', num: true, f: (r) => (r.consecutiveFailures ? `<span class="err">${r.consecutiveFailures}</span>` : '0') },
        ], arr(d.replication))}` : ''}`;
    }).join('');
    return `
      <h2>Forest ${esc(f.name)}</h2>
      <div class="grid wide">
        <div class="card"><dl class="kv">
          <dt>Functional level</dt><dd>${esc(f.mode)}</dd>
          <dt>Schema version</dt><dd>${esc(f.schemaVersion)}</dd>
          <dt>Domains</dt><dd>${arr(f.domains).map(esc).join(', ')}</dd>
          <dt>UPN suffixes</dt><dd>${arr(f.upnSuffixes).map((u) => `<code>${esc(u)}</code>`).join(' ') || '–'}</dd>
          <dt>Recycle Bin</dt><dd>${f.recycleBinEnabled ? pill('ok', 'Enabled') : pill('warn', 'Not enabled')}</dd>
          <dt>Tombstone lifetime</dt><dd>${esc(f.tombstoneLifetimeDays)} days</dd>
          <dt>Global catalogs</dt><dd>${arr(f.globalCatalogs).map(esc).join(', ')}</dd>
        </dl></div>
        <div>${table([{ h: 'FSMO role', f: (r) => esc(r.role) }, { h: 'Scope', f: (r) => esc(r.scope) }, { h: 'Holder', f: (r) => `<span class="mono">${esc(r.holder)}</span>` }], fsmoRows)}</div>
      </div>
      <h2>Sites and domain controllers</h2>
      <div class="grid wide">
        ${arr(ad.sites).map((s) => `<div class="card"><h3>${esc(s.name)}</h3><div class="muted" style="font-size:13px">Subnets: ${arr(s.subnets).map((x) => `<code>${esc(x)}</code>`).join(' ') || 'none'}</div>
          <ul style="margin:8px 0 0;padding-left:18px">${arr(ad.domainControllers).filter((d) => d.site === s.name).map((d) => `<li>${esc(d.name)}</li>`).join('') || '<li class="muted">No DCs</li>'}</ul></div>`).join('')}
      </div>
      ${arr(ad.siteLinks).length ? `<p class="note">Site links: ${arr(ad.siteLinks).map((l) => `${esc(l.name)} (cost ${l.cost}, every ${l.intervalMinutes} min: ${arr(l.sites).map(esc).join(', ')})`).join('; ')}</p>` : ''}
      <div style="margin-top:16px">${table([
        { h: 'DC', f: (d) => `<b>${esc(d.name)}</b><div class="muted mono" style="font-size:12px">${esc(d.hostName)}</div>` },
        { h: 'Site', f: (d) => esc(d.site) }, { h: 'IPv4', f: (d) => `<span class="mono">${esc(d.ipv4)}</span>` },
        { h: 'OS', f: (d) => `${esc(d.os)}<div class="muted" style="font-size:12px">${esc(d.osVersion)}</div>` },
        { h: 'GC', f: (d) => yesno(d.isGC) }, { h: 'RODC', f: (d) => (d.isRODC ? pill('info', 'RODC') : '–') },
        { h: 'FSMO roles', f: (d) => arr(d.fsmo).map((r) => pill('info', r.replace('Master', '').replace('Emulator', ''))).join(' ') || '–' },
        { h: 'LDAP', f: (d) => (d.ldapReachable ? pill('ok', 'Up') : pill('bad', 'Down')) },
      ], arr(ad.domainControllers))}</div>
      ${domains}
      <h2>AD findings</h2>${findingsHtml(ad.findings)}`;
  }
  const countTile = (label, n, hint) => `<div class="card tile"><div class="label">${esc(label)}</div><div class="value">${num(n)}</div><div class="hint">${esc(hint)}</div></div>`;
  function ouTree(d, cloudDns, overlapDns) {
    const nodes = arr(d.tree), byParent = {};
    nodes.forEach((n) => { (byParent[n.parent.toLowerCase()] ||= []).push(n); });
    const fmt = (c) => [['users', 'u'], ['groups', 'g'], ['computers', 'c'], ['contacts', 'ct'], ['gmsas', 'gmsa']].filter(([k]) => c[k]).map(([k, l]) => `${c[k]} ${l}`).join(' · ');
    const total = (n) => { const c = { ...n.counts }; (byParent[n.dn.toLowerCase()] || []).forEach((k) => { const t = total(k); for (const x in t) c[x] = (c[x] || 0) + t[x]; }); return c; };
    const render = (parent) => {
      const kids = (byParent[parent.toLowerCase()] || []).sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'ou' ? -1 : 1));
      if (!kids.length) return '';
      return `<ul>${kids.map((n) => {
        const dn = n.dn.toLowerCase();
        const tags = (overlapDns.includes(dn) ? '<span class="tag overlap">Connect + Cloud Sync</span>' : cloudDns.includes(dn) ? '<span class="tag cloud">Cloud Sync</span>' : '')
          + (n.type === 'ou' && !n.protected ? ' <span class="tag" style="color:var(--muted)" title="Not protected from accidental deletion">unprotected</span>' : '')
          + (n.gpoLinked ? ' <span class="tag" style="color:var(--muted)">GPO</span>' : '');
        const t = total(n), own = fmt(n.counts), all = fmt(t);
        const label = `<span class="ico">${n.type === 'ou' ? '' : '□'}</span><span>${esc(n.name)}</span>${tags}<span class="counts" title="${esc(n.dn)}">${all || 'empty'}${own !== all && own ? ` <span title="directly in this OU">(${own} here)</span>` : ''}</span>`;
        const sub = render(n.dn);
        return sub ? `<li><details open><summary class="node">${label}</summary>${sub}</details></li>` : `<li><div class="node">${n.type === 'ou' ? label.replace('<span class="ico"></span>', '<span class="ico">•</span>') : label}</div></li>`;
      }).join('')}</ul>`;
    };
    return `<div class="node" style="font-weight:600"><span class="ico">◆</span>${esc(d.dn)}</div>${render(d.dn)}`;
  }

  function connectView() {
    const cs = state.data['connect-sync'];
    if (!cs) return missing('Connect Sync');
    if (!cs.installed) return `<div class="empty">Entra Connect Sync is not installed on ${esc(cs.server)}.</div>`;
    const st = cs.settings, sc = cs.scheduler;
    const schedState = sc.overdueMinutes > 0 ? pill('bad', `Overdue ${sc.overdueMinutes} min`) : sc.inProgress ? pill('info', 'Cycle running') : sc.suspended ? pill('warn', 'Suspended') : sc.syncCycleEnabled ? pill('ok', 'Enabled') : pill('warn', 'Disabled');
    const runDetail = (r) => {
      if (!r) return '–';
      const d = r.detail; let x = '';
      if (d) {
        const ex = d.exportAdd + d.exportUpdate + d.exportDelete + d.exportRename;
        const sg = d.stageAdd + d.stageUpdate + d.stageDelete;
        const bits = [];
        if (sg) bits.push(`staged ${d.stageAdd}/${d.stageUpdate}/${d.stageDelete}`);
        if (ex) bits.push(`exported ${d.exportAdd} add · ${d.exportUpdate} upd · ${d.exportDelete} del`);
        const fails = d.stageFailure + d.exportFailure + d.flowFailure;
        if (fails) bits.push(`<span class="err">${fails} failures</span>`);
        if (d.errorCount) bits.push(`<span class="err">${d.errorCount} errors</span>`);
        x = bits.length ? `<div class="muted" style="font-size:12px">${bits.join(' · ')}</div>` : '';
      }
      return `${r.result === 'success' ? pill('ok', 'success') : pill(/warning/.test(r.result) ? 'warn' : 'bad', r.result)} ${when(r.startUtc)}${x}`;
    };
    const conns = arr(cs.connectors).map((c) => `
      <div class="card">
        <h3>${esc(c.name)} <span class="pill p-muted">${esc(c.type === 'Extensible2' ? 'Entra ID' : c.type)}</span></h3>
        <dl class="kv">
          ${arr(c.lastRuns).sort((a, b) => a.profile.localeCompare(b.profile)).map((r) => `<dt>${esc(r.profile)}</dt><dd>${runDetail(r)}</dd>`).join('')}
          <dt>Last export run</dt><dd>${c.lastExport ? runDetail(c.lastExport) : st.stagingMode ? '<span class="muted">None (staging mode)</span>' : '<span class="muted">None in history</span>'}</dd>
          <dt>Pending exports</dt><dd>${c.pendingExports ? `${num(c.pendingExports.adds)} add · ${num(c.pendingExports.updates)} update · ${num(c.pendingExports.deletes)} delete` : '–'}</dd>
          <dt>Connector space</dt><dd>${num(c.connectorSpaceObjects)} objects</dd>
          ${arr(c.scope).map((p) => `<dt>Scope (${esc(p.partition)})</dt><dd>Include ${arr(p.include).map((x) => `<code>${esc(x)}</code>`).join(' ')}<br>Exclude ${arr(p.exclude).map((x) => `<code>${esc(x)}</code>`).join(' ') || 'nothing'}</dd>`).join('')}
        </dl>
      </div>`).join('');
    const errs = arr(cs.failedRuns).flatMap((r) => arr(r.detail?.errors).map((e) => ({ ...e, run: r })));
    return `
      <div class="grid">
        <div class="card tile ${st.stagingMode ? 'stripe-info' : 'stripe-ok'}"><div class="label">Mode</div><div class="value">${st.stagingMode ? 'Staging' : 'Active'}</div><div class="hint">${st.stagingMode ? 'Imports and syncs, exports nothing' : 'Exporting to AD and Entra'}</div></div>
        <div class="card tile stripe-${sc.overdueMinutes > 0 ? 'bad' : 'ok'}"><div class="label">Scheduler</div><div class="value">${schedState}</div><div class="hint">Every ${esc(sc.interval)} · next ${esc(sc.nextPolicy)} ${sc.overdueMinutes > 0 ? `was due ${ago(sc.nextRunUtc)}` : ago(sc.nextRunUtc)}</div></div>
        <div class="card tile"><div class="label">Last cycle</div><div class="value">${ago(cs.lastCycleUtc)}</div><div class="hint">${cs.historySuccessRate}% of ${cs.historyRuns} runs in history succeeded</div></div>
        <div class="card tile stripe-${cs.service.state === 'Running' ? 'ok' : 'bad'}"><div class="label">Service</div><div class="value">ADSync ${esc(cs.service.state)}</div><div class="hint">v${esc(st.version)} on ${esc(cs.server)} · auto-upgrade ${esc(st.autoUpgrade)}</div></div>
      </div>
      <h2>Connectors</h2><div class="grid wide">${conns}</div>
      <h2>Findings</h2>${findingsHtml(cs.findings)}
      <h2>Recent runs</h2>
      ${table([{ h: 'Connector', f: (r) => esc(r.connector) }, { h: 'Run profile', f: (r) => esc(r.profile) }, { h: 'Result', f: (r) => (r.result === 'success' ? pill('ok', r.result) : pill('bad', r.result)) },
        { h: 'Started', f: (r) => when(r.startUtc) }, { h: 'Run #', num: true, f: (r) => esc(r.runNumber) }], arr(cs.recentRuns))}
      <h2>Run errors</h2>
      ${arr(cs.failedRuns).length ? table([{ h: 'Run', f: (r) => `${esc(r.connector)} / ${esc(r.profile)}` }, { h: 'Result', f: (r) => pill('bad', r.result) }, { h: 'When', f: (r) => when(r.startUtc) },
        { h: 'Failures', f: (r) => (r.detail ? `stage ${r.detail.stageFailure} · flow ${r.detail.flowFailure} · export ${r.detail.exportFailure}` : '–') }], arr(cs.failedRuns)) : '<div class="card muted">Every run in the history succeeded.</div>'}
      ${errs.length ? `<div style="margin-top:12px">${table([{ h: 'Object', f: (e) => `<span class="mono">${esc(e.dn)}</span>` }, { h: 'Error', f: (e) => `${esc(e.type)}<div class="muted" style="font-size:12px">${esc(e.detail)}</div>` }, { h: 'Run', f: (e) => esc(`${e.run.connector} / ${e.run.profile}`) }], errs)}</div>` : ''}
      <h2>Configuration</h2>
      <div class="grid wide">
        <div class="card"><dl class="kv">
          <dt>Sign-in method</dt><dd>${esc(st.signOnMethod)}${cs.passwordHashSync ? ` · PHS ${cs.passwordHashSync.enabled ? 'on' : 'off'}` : ''}</dd>
          <dt>Seamless SSO</dt><dd>${yesno(st.seamlessSso)}</dd>
          <dt>Source anchor</dt><dd><code>${esc(st.sourceAnchor)}</code></dd>
          <dt>Tenant identity</dt><dd>${esc(st.tenantIdentityType)}</dd>
          <dt>Delete threshold</dt><dd>${st.deleteThresholdOn ? `${pill('ok', 'On')} ${esc(st.deleteThreshold)}` : pill('warn', 'Off')}</dd>
          <dt>Group filtering</dt><dd>${yesno(st.groupFiltering, false)}</dd>
          <dt>Exchange hybrid</dt><dd>${yesno(st.hybridExchange)}</dd>
          <dt>Writeback</dt><dd>password ${st.passwordWriteback ? 'on' : 'off'} · group ${st.groupWriteback ? 'on' : 'off'} · device ${st.deviceWriteback ? 'on' : 'off'}</dd>
        </dl></div>
        <div class="card"><dl class="kv">
          <dt>Sync rules</dt><dd>${num(cs.rules.total)} total · ${num(cs.rules.custom)} custom · ${num(cs.rules.disabled)} disabled</dd>
          <dt>No-flow rules</dt><dd>${arr(cs.rules.noFlowRules).map(esc).join(', ') || 'None'}</dd>
          <dt>Connect Health</dt><dd>${arr(cs.health).map((h) => `${esc(h.name)} ${h.state === 'Running' ? pill('ok', 'Running') : pill('warn', h.state)} <span class="muted">v${esc(h.version)}</span>`).join('<br>') || 'Not installed'}</dd>
        </dl>
        ${arr(cs.rules.customRules).length ? `<div style="margin-top:10px">${table([{ h: 'Custom rule', f: (r) => esc(r.name) }, { h: 'Dir', f: (r) => esc(r.direction) }, { h: 'Prec', num: true, f: (r) => esc(r.precedence) }], arr(cs.rules.customRules))}</div>` : ''}
        </div>
      </div>
      <h2>Event log (24 h, warnings and errors)</h2>
      ${table([{ h: 'Time', f: (e) => when(e.timeUtc) }, { h: 'ID', f: (e) => esc(e.id) }, { h: 'Level', f: (e) => pill(e.level === 'Warning' ? 'warn' : 'bad', e.level) }, { h: 'Message', f: (e) => esc(e.message) }], arr(cs.events), 'No sync warnings or errors in the last 24 hours.')}`;
  }

  function cloudView() {
    const cl = state.data['cloud-sync'];
    if (!cl) return missing('Cloud Sync');
    const L = cl.local, C = cl.cloud;
    const jobs = arr(C.jobs);
    const jobCard = (j) => {
      const q = j.quarantine;
      const sev = q || j.status === 'Quarantine' ? 'bad' : j.status === 'Active' ? 'ok' : 'warn';
      return `<div class="card stripe-${sev}">
        <h3>${esc(j.servicePrincipal)} ${pill(sev, j.status)} <span class="pill p-muted">${esc(j.template)}</span></h3>
        <dl class="kv">
          <dt>Last run</dt><dd>${j.lastExecution ? `${esc(j.lastExecution.state)} · ${when(j.lastExecution.endedUtc || j.lastExecution.beganUtc)}` : '–'}${j.lastExecution?.error?.message ? `<div class="err">${esc(j.lastExecution.error.code)}: ${esc(j.lastExecution.error.message)}</div>` : ''}</dd>
          <dt>Last success</dt><dd>${when(j.lastSuccessUtc)}</dd>
          <dt>Last export</dt><dd>${when(j.lastSuccessWithExportsUtc)}</dd>
          <dt>Steady state</dt><dd>${when(j.steadyStateLastUtc)}</dd>
          <dt>Quarantine</dt><dd>${q ? `<span class="err">${esc(q.reason)} since ${when(q.since)}</span>${q.error?.message ? `<div class="muted">${esc(q.error.message)}</div>` : ''}${q.nextAttempt ? `<div class="muted">Next attempt ${when(q.nextAttempt)}</div>` : ''}` : pill('ok', 'None')}</dd>
          <dt>Consecutive failures</dt><dd>${num(j.successiveFailures)}</dd>
          <dt>Schedule</dt><dd>${j.schedule ? `${esc(j.schedule.state)} · ${esc(j.schedule.interval)}` : '–'}</dd>
          <dt>Synced objects</dt><dd>${arr(j.entryCounts).map((e) => `${esc(e.type)} ${num(e.count)}`).join(' · ') || '–'}</dd>
          <dt>Scope</dt><dd>${arr(j.scopeContainers).map((x) => `<code>${esc(x)}</code>`).join(' ')}${arr(j.scopeGroups).length ? ` groups: ${arr(j.scopeGroups).map(esc).join(', ')}` : ''}${j.scopeNote ? `<span class="muted">${esc(j.scopeNote)}</span>` : ''}</dd>
        </dl></div>`;
    };
    const svc = arr(L.services).filter((s) => s.installed);
    return `
      <h2>Agent on ${esc(cl.server)}</h2>
      ${L.installed ? `<div class="grid">${svc.map((s) => `<div class="card tile stripe-${s.state === 'Running' ? 'ok' : 'bad'}"><div class="label">${esc(s.display || s.name)}</div><div class="value">${esc(s.state)}</div><div class="hint">v${esc(s.version)} · ${esc(s.startMode)} · runs as <span class="mono">${esc(s.account)}</span></div></div>`).join('')}
        <div class="card tile stripe-${L.traceDeniedCount ? 'warn' : 'ok'}"><div class="label">Trace log</div><div class="value">${num(L.traceDeniedCount)} access denied</div><div class="hint mono" style="font-size:11px">${esc(L.traceFile)}</div></div></div>
        <div style="margin-top:16px;display:grid;gap:16px">
          <div>${table([{ h: 'Endpoint (443)', f: (e) => `<span class="mono">${esc(e.host)}</span>` }, { h: 'Reachable', f: (e) => (e.reachable ? pill('ok', 'Yes') : pill('bad', 'No')) }], arr(L.endpoints))}</div>
          <div>${table([{ h: 'Event', f: (e) => esc(e.id) }, { h: 'Count (7 d)', num: true, f: (e) => num(e.count) }, { h: 'Last', f: (e) => when(e.lastUtc) }, { h: 'Message', f: (e) => `${pill(e.level === 'Warning' ? 'warn' : 'bad', e.level)} ${esc(e.message)}` }], arr(L.eventSummary), 'No agent warnings or errors in the last 7 days.')}</div>
        </div>` : '<div class="card muted">The Cloud Sync provisioning agent is not installed on this server.</div>'}
      <h2>Provisioning jobs (Microsoft Graph)</h2>
      ${C.connected ? `<p class="note">Signed in as ${esc(C.account)}.${C.organization ? ` Tenant ${esc(C.organization.name)}: directory sync ${C.organization.syncEnabled ? 'enabled' : 'disabled'}, last sync from any engine ${when(C.organization.lastSyncUtc)}, last password sync ${when(C.organization.lastPasswordSyncUtc)}.` : ''}</p>
        <div class="grid wide">${jobs.map(jobCard).join('') || '<div class="card muted">No Cloud Sync jobs found.</div>'}</div>
        ${arr(C.agents).length ? `<h3 style="margin-top:20px">Registered agents</h3>${table([{ h: 'Machine', f: (a) => esc(a.machine) }, { h: 'Group', f: (a) => esc(a.group) }, { h: 'IP', f: (a) => esc(a.ip) }, { h: 'Status', f: (a) => pill(a.status === 'active' ? 'ok' : 'warn', a.status) }], arr(C.agents))}` : ''}
        <h3 style="margin-top:20px">Provisioning failures (24 h)</h3>
        ${C.provisioningError ? `<div class="card muted">Provisioning logs not readable: ${esc(C.provisioningError)}</div>` : table([{ h: 'Time', f: (p) => when(p.timeUtc) }, { h: 'Action', f: (p) => esc(p.action) }, { h: 'Source', f: (p) => esc(p.source) }, { h: 'Error', f: (p) => esc(p.error) }], arr(C.provisioningFailures), 'No provisioning failures in the last 24 hours.')}`
        : `<div class="card stripe-warn"><h3>Not signed in to Microsoft Graph</h3><p class="muted" style="margin:0">Job status, quarantine and scope live in Entra, not on the server. Restart ad360 with <code>.\\Start-Ad360.ps1 -SignIn</code> and sign in with a Hybrid Identity Administrator (or set <code>graphMode</code> to <code>certificate</code> in config.json for unattended use).</p>${C.error ? `<p class="note">${esc(C.error)}</p>` : ''}</div>`}
      <h2>Findings</h2>${findingsHtml(cl.findings)}`;
  }

  function overlapView() {
    const ov = state.data.overlap;
    if (!ov) return missing('overlap');
    const label = { none: pill('ok', 'No overlap'), latent: pill('warn', 'Overlap, held back by staging mode'), active: pill('bad', 'Overlap, both engines exporting'), mitigated: pill('info', 'Overlap with no-flow rules') }[ov.state] || esc(ov.state);
    return `
      <div class="card stripe-${worst(ov.findings)}"><h3>${label}</h3>${findingsHtml(ov.findings.filter((f) => f.severity !== 'ok'), 'Each object is claimed by at most one engine.')}</div>
      <h2>Scope side by side</h2>
      <div class="scope">
        <div class="card"><h3>Entra Connect Sync ${ov.connectStaging ? pill('info', 'staging') : pill('ok', 'active')}</h3>
          ${arr(ov.connectScope).map((s) => `<div class="muted" style="font-size:13px">${esc(s.connector)} · ${esc(s.partition)}</div><div>Includes</div><ul>${arr(s.include).map((x) => `<li><code>${esc(x)}</code></li>`).join('')}</ul><div>Excludes</div><ul>${arr(s.exclude).map((x) => `<li><code>${esc(x)}</code></li>`).join('') || '<li class="muted">nothing</li>'}</ul>`).join('') || '<p class="muted">Connect Sync not installed or not readable.</p>'}
          <p class="note">No-flow rules: ${arr(ov.noFlowRules).map(esc).join(', ') || 'none'}</p></div>
        <div class="card"><h3>Entra Cloud Sync ${ov.cloudScopeSource === 'graph' ? pill('ok', 'from Graph') : pill('warn', 'assumed')}</h3>
          <div>Containers</div><ul>${arr(ov.containers).map((c) => `<li><code>${esc(c.container)}</code></li>`).join('') || '<li class="muted">none</li>'}</ul>
          ${arr(ov.cloudGroups).length ? `<div>Groups</div><ul>${arr(ov.cloudGroups).map((g) => `<li>${esc(g)}</li>`).join('')}</ul>` : ''}
          ${ov.cloudScopeSource !== 'graph' ? '<p class="note">Read from <code>cloudSync.assumedScopeContainers</code> in config.json. Sign in to Graph to read the real scope.</p>' : ''}</div>
      </div>
      <h2>Objects both engines claim</h2>
      ${table([{ h: 'Container', f: (c) => `<span class="mono">${esc(c.container)}</span>` }, { h: 'In Connect scope', f: (c) => (c.inConnectScope ? pill('warn', `Yes (${c.connector})`) : pill('ok', 'No')) },
        { h: 'Users', num: true, f: (c) => num(c.users) }, { h: 'Groups', num: true, f: (c) => num(c.groups) }, { h: 'Contacts', num: true, f: (c) => num(c.contacts) }], arr(ov.containers))}
      ${(() => { const objs = arr(ov.containers).flatMap((c) => arr(c.sampleObjects)); return objs.length ? `<div style="margin-top:12px">${table([{ h: 'Name', f: (o) => esc(o.name) }, { h: 'Class', f: (o) => esc(o.class) }, { h: 'UPN', f: (o) => esc(o.upn) }, { h: 'DN', f: (o) => `<span class="mono" style="font-size:12px">${esc(o.dn)}</span>` }], objs)}</div>` : ''; })()}
      <p class="note">Microsoft supports running both engines in one domain only when their scopes are mutually exclusive, or during a pilot where Connect keeps the objects with cloudNoFlow/JoinNoFlow rules so it doesn't export them.</p>`;
  }

  function compareView() {
    // Mark cells that start with Yes / No so the table scans quickly; the wording itself is unchanged.
    const cell = (t) => { const m = /^(Yes|No)\b/.exec(t); return m ? `<span class="yn ${m[1] === 'Yes' ? 'yes' : 'no'}" aria-hidden="true"></span>${esc(t)}` : esc(t); };
    return `
      <h2>Connect Sync and Cloud Sync, side by side</h2>
      <div class="tbl compare"><table>
        <thead><tr><th>Feature</th><th>Connect Sync</th><th>Cloud Sync</th></tr></thead>
        <tbody>${SYNC_COMPARISON.map(([f, a, b]) => `<tr><th scope="row">${esc(f)}</th><td>${cell(a)}</td><td>${cell(b)}</td></tr>`).join('')}</tbody>
      </table></div>`;
  }

  // ---------- Expected sync ----------
  const EXP_FILTERS = [
    { key: 'expected', label: 'Expected in Entra', test: (o) => o.engines.length > 0 },
    { key: 'both', label: 'Both engines', test: (o) => o.engines.length > 1 },
    { key: 'pending', label: 'Connect changes pending', test: (o) => /^pending-/.test(o.connect) },
    { key: 'gap', label: 'Entra mismatch', test: (o) => o.entra && (o.entra.present !== o.engines.length > 0) },
    { key: 'none', label: 'Not syncing', test: (o) => !o.engines.length },
    { key: 'all', label: 'All objects', test: () => true },
  ];
  state.exp = { filter: 'expected', type: '', q: '' };
  const CONNECT_PILL = {
    synced: ['ok', 'Synced'], 'pending-add': ['info', 'Will add'], 'pending-update': ['info', 'Will update'], 'pending-delete': ['warn', 'Will delete'],
    filtered: ['muted', 'Filtered'], 'out-of-scope': ['muted', 'Out of scope'], 'not-imported': ['warn', 'Not imported'], unknown: ['muted', 'Unknown'],
  };
  const CLOUD_PILL = { expected: ['ok', 'In scope'], excluded: ['muted', 'Excluded'], 'out-of-scope': ['muted', 'Out of scope'] };
  function expRowsHtml() {
    const d = state.data['sync-expected']; if (!d) return '';
    const f = EXP_FILTERS.find((x) => x.key === state.exp.filter) || EXP_FILTERS[0];
    const q = state.exp.q.trim().toLowerCase();
    const rows = arr(d.objects).filter((o) => f.test(o) && (!state.exp.type || o.class === state.exp.type)
      && (!q || [o.name, o.sam, o.upn, o.dn].some((v) => (v || '').toLowerCase().includes(q))));
    const entraCell = (o) => !o.entra ? '<span class="muted">–</span>'
      : o.entra.present ? `${pill(o.engines.length ? 'ok' : 'warn', 'In Entra')}${o.entra.errors ? ` ${pill('bad', `${o.entra.errors} errors`)}` : ''}<div class="muted" style="font-size:12px">${o.entra.lastSyncUtc ? `synced ${ago(o.entra.lastSyncUtc)}` : ''}</div>`
      : o.engines.length ? pill('bad', 'Missing') : pill('muted', 'Not in Entra');
    return `<div class="note" style="margin-bottom:8px">${rows.length} of ${arr(d.objects).length} objects</div>` + table([
      { h: 'Object', f: (o) => `<b>${esc(o.name)}</b>${o.disabled ? ` ${pill('muted', 'disabled')}` : ''}<div class="muted" style="font-size:12px">${esc(o.upn || o.sam || '')}</div><div class="muted mono" style="font-size:11px">${esc(o.dn)}</div>` },
      { h: 'Type', f: (o) => esc(o.class) },
      { h: 'Connect Sync', f: (o) => { const p = CONNECT_PILL[o.connect] || ['muted', o.connect]; return `${pill(p[0], p[1])}<div class="muted" style="font-size:12px">${esc(o.connectWhy)}</div>`; } },
      { h: 'Cloud Sync', f: (o) => { const p = CLOUD_PILL[o.cloud] || ['muted', o.cloud]; return `${pill(p[0], p[1])}<div class="muted" style="font-size:12px">${esc(o.cloudWhy)}</div>`; } },
      { h: 'Expected', f: (o) => (o.engines.length > 1 ? pill('warn', 'Both engines') : o.engines.length ? pill('ok', o.engines[0]) : pill('muted', 'Neither')) },
      { h: 'In Entra', f: entraCell },
    ], rows, 'No objects match this filter.');
  }
  function expectedView() {
    const d = state.data['sync-expected'];
    if (!d) return missing('expected sync');
    arr(d.objects).forEach((o) => { o.engines = arr(o.engines); });
    const s = d.summary;
    const types = ['user', 'group', 'contact', 'computer', 'gmsa'].filter((k) => s[k] && s[k].total);
    const notes = [];
    if (d.connectStaging) notes.push('Connect Sync is in staging mode, so its "Synced" and "Will add/update" states are what it <i>would</i> send. Nothing goes out until staging is turned off.');
    if (d.cloudScopeSource !== 'graph') notes.push('The Cloud Sync scope is assumed from config.json, because Graph isn\'t signed in.');
    if (!d.entraAvailable) notes.push(esc(d.entraNote || 'What is actually in Entra is not shown.') + ' Start ad360 with <code>-SignIn</code> to compare with Entra.');
    if (d.connectNote) notes.push(esc(d.connectNote));
    return `
      <h2>What should be in Entra</h2>
      <p class="muted" style="margin-top:0">Every user, group, contact and computer in AD, and which engine is set up to sync it. Connect Sync's answer comes from its own connector spaces, so it reflects the sync rules, not only the OU scope.</p>
      ${notes.map((n) => `<p class="note">${n}</p>`).join('')}
      ${table([
        { h: 'Type', f: (k) => esc(k) },
        { h: 'In AD', num: true, f: (k) => num(s[k].total) },
        { h: 'Connect Sync', num: true, f: (k) => num(s[k].connect) },
        { h: 'Cloud Sync', num: true, f: (k) => num(s[k].cloud) },
        { h: 'Both', num: true, f: (k) => (s[k].both ? `<span style="color:var(--warn);font-weight:600">${num(s[k].both)}</span>` : '0') },
        { h: 'Neither', num: true, f: (k) => num(s[k].none) },
        { h: 'In Entra', num: true, f: (k) => (s[k].inEntra == null ? '–' : num(s[k].inEntra)) },
      ], types)}
      ${arr(d.findings).length ? `<div style="margin-top:12px">${findingsHtml(d.findings)}</div>` : ''}
      <h2>Objects</h2>
      <div class="filters">
        <div class="chips" role="group" aria-label="Filter">${EXP_FILTERS.map((f) => `<button type="button" class="chip" data-exp-filter="${f.key}" aria-pressed="${state.exp.filter === f.key}">${esc(f.label)} <span class="muted">${arr(d.objects).filter(f.test).length}</span></button>`).join('')}</div>
        <select id="expType" aria-label="Object type"><option value="">All types</option>${types.map((k) => `<option value="${k}" ${state.exp.type === k ? 'selected' : ''}>${esc(k)}</option>`).join('')}</select>
        <input id="expQ" type="search" placeholder="Search name, UPN or DN" value="${esc(state.exp.q)}" aria-label="Search objects">
      </div>
      <div id="expRows">${expRowsHtml()}</div>`;
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-exp-filter]'); if (!b) return;
    state.exp.filter = b.dataset.expFilter;
    document.querySelectorAll('[data-exp-filter]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    $('#expRows').innerHTML = expRowsHtml();
  });
  document.addEventListener('input', (e) => {
    if (e.target.id === 'expQ') { state.exp.q = e.target.value; $('#expRows').innerHTML = expRowsHtml(); }
    if (e.target.id === 'expType') { state.exp.type = e.target.value; $('#expRows').innerHTML = expRowsHtml(); }
  });

  // ---------- Hardening ----------
  // Checks are the same ones HeatMap 360 runs (hardening\HardeningChecks.ps1). Changes are only made from the
  // console with Invoke-Ad360Hardening.ps1, which previews, asks, journals and can roll back.
  state.hard = { filter: 'todo', open: {} };
  const HARD_STATUS = { pass: ['ok', 'In place'], fail: ['bad', 'Not in place'], warn: ['warn', 'Partly'], info: ['info', 'Review'], unknown: ['muted', 'Unknown'] };
  const HARD_READY = { ready: ['ok', 'Ready'], check: ['warn', 'Check first'], blocked: ['bad', 'Blocked'], na: ['muted', '–'] };
  const HARD_IMPACT = { low: 'ok', medium: 'warn', high: 'bad' };
  const HARD_FILTERS = [
    { key: 'todo', label: 'To do', test: (i) => i.status !== 'pass' },
    { key: 'ready', label: 'Ready to apply', test: (i) => i.status !== 'pass' && i.plan?.automated && i.readiness !== 'blocked' && arr(i.plan?.steps).length },
    { key: 'blocked', label: 'Blocked', test: (i) => i.readiness === 'blocked' && i.status !== 'pass' },
    { key: 'pass', label: 'In place', test: (i) => i.status === 'pass' },
    { key: 'all', label: 'All', test: () => true },
  ];
  const cmd = (t) => `<code class="cmd" title="Run in an elevated Windows PowerShell on SYNC01, in C:\\src\\ad360">${esc(t)}</code>`;
  function hardItem(i) {
    const p = i.plan || {}, st = HARD_STATUS[i.status] || ['muted', i.status], rd = HARD_READY[i.readiness] || ['muted', i.readiness];
    const steps = arr(p.steps), machines = arr(i.machines), objects = arr(i.objects);
    const base = `.\\Invoke-Ad360Hardening.ps1 -Id ${i.id}`;
    const body = `
      <p style="margin:0 0 8px">${esc(i.why)}</p>
      <div class="kv"><span>Current</span><div>${esc(i.current)}</div><span>Target</span><div>${esc(i.target)}</div>
        <span>Readiness</span><div>${pill(rd[0], rd[1])} ${esc(i.readinessWhy || '')}</div><span>Source</span><div class="muted">${esc(i.sources)}</div></div>
      ${machines.length ? table([{ h: 'Machine', f: (m) => esc(m.name) }, { h: 'Now', f: (m) => `<span class="mono" style="font-size:12px">${esc(m.value)}</span>` }, { h: '', f: (m) => (m.ok ? pill('ok', 'OK') : pill('bad', 'Change')) }], machines) : ''}
      ${objects.length ? table([{ h: 'Object', f: (o) => `<b>${esc(o.name)}</b><div class="muted mono" style="font-size:11px">${esc(o.dn)}</div>` }, { h: 'Detail', f: (o) => esc(o.detail) }, { h: 'Note', f: (o) => (o.note ? `<span style="color:var(--warn)">${esc(o.note)}</span>` : '') }], objects) : ''}
      ${arr(i.evidence).length ? `<ul class="ev">${arr(i.evidence).map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : ''}
      <h3>Remediation</h3>
      ${!p.automated ? `<p class="note">${esc(arr(p.notes).join(' '))}</p>` : `
        <div class="kv"><span>Impact</span><div>${pill(HARD_IMPACT[p.impact] || 'muted', p.impact)} ${esc(p.breaks)}</div>
          <span>Rollback</span><div>${p.reversible === 'full' ? pill('ok', 'Full') : p.reversible === 'partial' ? pill('warn', 'Partial') : pill('bad', 'None')}</div>
          ${p.gpo ? `<span>Delivered by</span><div>GPO <b>${esc(p.gpo.name)}</b>, linked first to ${arr(p.gpo.links).map(esc).join(' and ')}</div>` : ''}</div>
        ${steps.length ? table([{ h: 'Target', f: (s) => esc(s.target) }, { h: 'Change', f: (s) => esc(s.change) }, { h: 'From', f: (s) => `<span class="muted">${esc(s.from)}</span>` }, { h: 'To', f: (s) => `<b>${esc(s.to)}</b>` }], steps) : `<p class="note">Nothing to change.</p>`}
        ${arr(p.skipped).length ? `<ul class="ev">${arr(p.skipped).map((s) => `<li>Skipped: ${esc(s)}</li>`).join('')}</ul>` : ''}
        ${arr(p.notes).map((n) => `<p class="note">${esc(n)}</p>`).join('')}
        ${i.status !== 'pass' && (steps.length || arr(p.skipped).length) ? `<div class="cmds">
          <div><span class="muted">Preview</span> ${cmd(base)}</div>
          <div><span class="muted">Apply</span> ${cmd(`${base} -Apply${p.requireTargets || (arr(p.skipped).length && !steps.length) ? ' -Targets <name>' : ''}${i.readiness === 'blocked' ? '   # blocked: fix readiness first' : ''}`)}</div>
          <div><span class="muted">Roll back</span> ${p.reversible === 'none' ? '<span class="muted">not possible</span>' : cmd(`${base} -Rollback`)}</div></div>` : ''}`}`;
    return `<details class="hard s-${esc(i.status)}" data-hard="${esc(i.id)}" ${state.hard.open[i.id] ? 'open' : ''}>
      <summary><span>${pill(st[0], st[1])}</span><span class="ht">${esc(i.title)}</span>
        <span class="hm">${i.status !== 'pass' && p.automated ? `${pill(rd[0], rd[1])} ${pill(HARD_IMPACT[p.impact] || 'muted', `${p.impact} impact`)}` : !p.automated ? pill('muted', 'Manual') : ''}</span></summary>
      <div class="hb">${body}</div></details>`;
  }
  function hardList() {
    const d = state.data.hardening; if (!d) return '';
    const f = HARD_FILTERS.find((x) => x.key === state.hard.filter) || HARD_FILTERS[0];
    const items = arr(d.items).filter(f.test);
    if (!items.length) return '<div class="card muted">Nothing in this filter.</div>';
    const cats = [...new Set(items.map((i) => i.category))];
    return cats.map((c) => `<h3 class="cat">${esc(c)}</h3>${items.filter((i) => i.category === c).map(hardItem).join('')}`).join('');
  }
  function hardeningView() {
    const d = state.data.hardening;
    if (!d) return missing('hardening');
    const c = d.counts, items = arr(d.items);
    return `
      <h2>AD hardening</h2>
      <p class="muted" style="margin-top:0">Each item is checked read-only every 15 minutes. HeatMap 360 owns these checks; ad360 owns applying them. Nothing here changes AD: changes are made one item at a time with <code>Invoke-Ad360Hardening.ps1</code> on SYNC01, which previews, asks before changing anything, keeps a journal and can roll back.</p>
      <div class="grid">
        ${countTile('Not in place', c.fail, `${c.warn} partly · ${c.other} to review`)}
        ${countTile('In place', c.pass, `of ${items.length} items`)}
        ${countTile('Ready to apply', items.filter(HARD_FILTERS[1].test).length, `${items.filter(HARD_FILTERS[2].test).length} blocked by dependencies`)}
        ${countTile('Machines checked', arr(d.machinesChecked).length, arr(d.unreachable).length ? `${arr(d.unreachable).length} unreachable` : `checked ${ago(d.collectedAt)}`)}
      </div>
      ${arr(d.errors).length ? `<p class="note err">${arr(d.errors).map(esc).join('<br>')}</p>` : ''}
      ${arr(d.unreachable).length ? `<p class="note">Not reachable over SMB (445): ${arr(d.unreachable).map(esc).join('; ')}</p>` : ''}
      ${arr(d.notes).length ? `<p class="note">${arr(d.notes).map(esc).join('<br>')}</p>` : ''}
      <h2>Items</h2>
      <div class="filters"><div class="chips" role="group" aria-label="Filter">${HARD_FILTERS.map((f) => `<button type="button" class="chip" data-hard-filter="${f.key}" aria-pressed="${state.hard.filter === f.key}">${esc(f.label)} <span class="muted">${items.filter(f.test).length}</span></button>`).join('')}</div></div>
      <div id="hardRows">${hardList()}</div>
      <h2>Change journal</h2>
      ${table([
        { h: 'When', f: (j) => when(j.at) }, { h: 'Item', f: (j) => esc(j.id) }, { h: 'Action', f: (j) => (j.action === 'rollback' ? pill('info', 'Rollback') : pill('warn', 'Apply')) },
        { h: 'By', f: (j) => esc(j.by) }, { h: 'Result', f: (j) => (j.ok ? pill('ok', 'OK') : `${pill('bad', 'Failed')} <span class="err">${esc(j.error || '')}</span>`) + (j.rolledBack ? ` ${pill('muted', 'rolled back')}` : '') },
        { h: 'File', f: (j) => `<span class="mono" style="font-size:11px">${esc(j.file)}</span>` },
      ], arr(d.journal), 'No hardening changes have been made with ad360 yet.')}`;
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-hard-filter]'); if (!b) return;
    state.hard.filter = b.dataset.hardFilter;
    document.querySelectorAll('[data-hard-filter]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    $('#hardRows').innerHTML = hardList();
  });
  // Remember which items are expanded across the 5-second refresh.
  document.addEventListener('toggle', (e) => { const d = e.target; if (d.matches && d.matches('details[data-hard]')) state.hard.open[d.dataset.hard] = d.open; }, true);

  // ---------- Sync rules ----------
  state.rules = { dir: 'all', q: '' };
  const condHtml = (groups) => { const g = arr(groups); return g.length ? g.map((x) => `<code>${esc(x)}</code>`).join('<div class="muted" style="font-size:11px">OR</div>') : '<span class="muted">none</span>'; };
  function rulesRowsHtml() {
    const cs = state.data['connect-sync']; if (!cs?.rules?.all) return '';
    const q = state.rules.q.trim().toLowerCase();
    const rows = arr(cs.rules.all).filter((r) => (state.rules.dir === 'all' || r.direction === state.rules.dir)
      && (!q || [r.name, r.connector, r.source, r.target, ...arr(r.flows).map((f) => `${f.target} ${f.source}`), ...arr(r.scope)].some((v) => (v || '').toLowerCase().includes(q))));
    return `<div class="note" style="margin-bottom:8px">${rows.length} of ${arr(cs.rules.all).length} rules. Click a rule's name to see its attribute flows.</div>` + table([
      { h: 'Prec', num: true, f: (r) => esc(r.precedence) },
      { h: 'Rule', f: (r) => `<details><summary style="cursor:pointer"><b>${esc(r.name)}</b> ${r.disabled ? pill('warn', 'disabled') : ''} ${r.standard ? '' : pill('info', 'custom')} ${r.passwordSync ? pill('muted', 'password sync') : ''}</summary>
          ${r.description ? `<p class="muted" style="font-size:12.5px;margin:6px 0">${esc(r.description)}</p>` : ''}
          <div style="margin-top:6px">${table([{ h: 'Target attribute', f: (f) => `<span class="mono">${esc(f.target)}</span>` }, { h: 'Type', f: (f) => esc(f.type) + (f.once ? ' (once)' : '') }, { h: 'Source / expression', f: (f) => `<span class="mono" style="font-size:12px;white-space:pre-wrap">${esc(f.source)}</span>` }], arr(r.flows), 'No attribute flows.')}</div></details>` },
      { h: 'Direction', f: (r) => pill(r.direction === 'Inbound' ? 'info' : 'ok', r.direction) },
      { h: 'Connector', f: (r) => esc(r.connector) },
      { h: 'Objects', f: (r) => `<span class="mono" style="font-size:12px">${esc(r.source)} → ${esc(r.target)}</span>` },
      { h: 'Link', f: (r) => esc(r.linkType) },
      { h: 'Scoping filter', f: (r) => condHtml(r.scope) },
      { h: 'Join', f: (r) => condHtml(r.join) },
      { h: 'Flows', num: true, f: (r) => num(arr(r.flows).length) },
    ], rows, 'No rules match.');
  }
  function rulesView() {
    const cs = state.data['connect-sync'];
    if (!cs) return missing('Connect Sync');
    if (!cs.rules?.all) return '<div class="empty">Rule details arrive with the next collection.</div>';
    const all = arr(cs.rules.all), inb = all.filter((r) => r.direction === 'Inbound').length;
    return `
      <h2>Connect Sync rules</h2>
      <div class="grid">
        ${countTile('Rules', all.length, `${inb} inbound · ${all.length - inb} outbound`)}
        ${countTile('Custom', cs.rules.custom, cs.rules.custom ? 'Rules you or someone else added' : 'All rules are Microsoft defaults')}
        ${countTile('Disabled', cs.rules.disabled, '')}
        ${countTile('No-flow rules', arr(cs.rules.noFlowRules).length, 'cloudNoFlow / JoinNoFlow')}
      </div>
      <p class="note">How to read them: an <b>inbound</b> rule brings an object from a connector into the metaverse (Connect's central store), and an <b>outbound</b> rule sends it from the metaverse to a connector. For each attribute, the rule with the <b>lowest precedence number wins</b>. The scoping filter decides which objects a rule applies to. The groups are OR'ed, and the conditions inside a group are AND'ed. A <b>Provision</b> rule creates the object on the other side, and a <b>Join</b> rule only adds attributes to an object that is already linked.</p>
      <h2>All rules</h2>
      <div class="filters">
        <div class="chips" role="group" aria-label="Direction">${['all', 'Inbound', 'Outbound'].map((d) => `<button type="button" class="chip" data-rules-dir="${d}" aria-pressed="${state.rules.dir === d}">${d === 'all' ? 'All' : d}</button>`).join('')}</div>
        <input id="rulesQ" type="search" placeholder="Search rule, attribute or expression" value="${esc(state.rules.q)}" aria-label="Search rules">
      </div>
      <div id="rulesRows">${rulesRowsHtml()}</div>
      <h2>How to change them</h2>
      <div class="card">
        <ol style="margin:0;padding-left:20px;line-height:1.7">
          <li><b>Only to change which OUs sync</b>, don't touch the rules. Run <b>Microsoft Entra Connect → Configure → Customize synchronization options</b> and tick or untick OUs on the "Domain and OU filtering" page.</li>
          <li><b>To change attributes or filters</b>, open the <b>Synchronization Rules Editor</b> from the Start menu on SYNC01. You need to be in the ADSyncAdmins group.</li>
          <li><b>Never edit a default rule.</b> When you open one, the editor offers to <i>disable</i> it and make an editable copy. Upgrades overwrite default rules, so instead click <b>Add new rule</b> and give it a precedence <b>below 100</b> (for example 50). A low number wins over the defaults. Pick the connector, the object types, the link type (Join for attribute changes) and a scoping filter, then add only the transformations you need.</li>
          <li><b>To stop objects syncing</b>, the supported pattern is an <b>inbound</b> rule from <code>contoso.example</code> with a scoping filter that matches those objects and a constant flow <code>cloudFiltered = True</code>.</li>
          <li><b>Preview before it goes live.</b> While Connect is in staging mode, nothing is exported, so this is the safest time. After a rule change, run <code>Start-ADSyncSyncCycle -PolicyType Initial</code> in an elevated Windows PowerShell 5.1. Then check the <a href="#expected">Expected sync</a> page, or run <code>csexport</code>, to see what would change.</li>
          <li><b>Back up first.</b> Use the editor's <b>Export</b> button. It writes a PowerShell script that recreates the rule, which you can keep with your notes.</li>
        </ol>
        <p class="note" style="margin-bottom:0">Microsoft's guidance: keep custom rules to a minimum, never change the default rules, and keep a staging server so you can test rule changes before they reach production.</p>
      </div>`;
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-rules-dir]'); if (!b) return;
    state.rules.dir = b.dataset.rulesDir;
    document.querySelectorAll('[data-rules-dir]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    $('#rulesRows').innerHTML = rulesRowsHtml();
  });
  document.addEventListener('input', (e) => { if (e.target.id === 'rulesQ') { state.rules.q = e.target.value; $('#rulesRows').innerHTML = rulesRowsHtml(); } });


  // ---------- PQC readiness ----------
  function pqcView() {
    const d = state.data.pqc;
    const dl = PQC_DEADLINES.map((x) => countTile(`${x.short} by ${x.date.slice(5, 7)}/${x.date.slice(8)}/${x.date.slice(0, 4)}`, daysTo(x.date), 'days left (NSA PP-26-4956, EO 14412)')).join('');
    if (!d) return `<div class="grid">${dl}</div>${missing('PQC readiness')}`;
    const dcs = arr(d.dcs), certs = arr(d.certificates), maps = arr(d.mappings), keys = arr(d.keys), pk = arr(d.pkinit);
    const weakPill = (w) => (w == null ? pill('muted', 'Unknown') : w ? pill('bad', 'Weak') : pill('ok', 'OK'));
    return `
      <h2>Post-quantum readiness</h2>
      <p class="muted" style="margin-top:0">Directory side of the move to post-quantum: domain controllers and how users and computers sign in with certificates and keys. Weak means below ${esc(d.floor)}. Read-only, refreshed every 15 minutes (${when(d.collectedAt)}). Templates and CAs are on the <a href="#hardening">Hardening</a> page.</p>
      <div class="grid">${dl}
        ${countTile('DCs ready', dcs.filter((x) => x.status === 'ready').length, `of ${dcs.length}: Server 2025 build and a strong KDC certificate`)}
        ${countTile('Weak sign-in certificates', certs.filter((x) => x.weak).length + pk.filter((x) => x.weak).length, `${keys.filter((x) => x.weak === true).length} weak Hello/device keys · ${maps.filter((x) => /^weak/.test(x.strength)).length} weak mappings`)}
      </div>
      ${arr(d.errors).length ? `<p class="note err">${arr(d.errors).map(esc).join('<br>')}</p>` : ''}
      ${findingsHtml(d.findings, 'Nothing to report.')}
      <h2>Domain controllers</h2>
      ${table([
        { h: 'DC', f: (x) => `<b>${esc(x.name)}</b><div class="muted" style="font-size:12px">${esc(x.os || '')}</div>` },
        { h: 'Build', f: (x) => esc(x.build ? `${x.build}.${x.ubr ?? 0}` : '–') },
        { h: 'KDC certificate', f: (x) => (x.kdc ? `${esc(x.kdc.key)} · ${esc(x.kdc.sig)}<div class="muted" style="font-size:12px">${esc(x.kdc.template || '')} · expires ${esc(x.kdc.expires)} · ${esc(x.kdc.source)}</div>` : '<span class="err">none found</span>') },
        { h: 'Status', f: (x) => (x.status === 'ready' ? pill('ok', 'Ready') : x.status === 'not-ready' ? pill('warn', 'Not ready') : pill('muted', 'Unknown')) },
        { h: 'Why', f: (x) => esc([...arr(x.reasons), x.error].filter(Boolean).join('; ')) },
      ], dcs, 'No domain controllers found.')}
      <h2>Logon certificates on accounts</h2>
      <p class="muted" style="margin-top:0">Unexpired certificates with smart card logon, client authentication or PKINIT use, published on user and computer objects.</p>
      ${table([
        { h: 'Account', f: (x) => `<b>${esc(x.account)}</b> <span class="muted">${esc(x.kind)}</span>` }, { h: 'Use', f: (x) => esc(x.use) },
        { h: 'Key', f: (x) => esc(x.key) }, { h: 'Signature', f: (x) => esc(x.sig) }, { h: 'Template', f: (x) => esc(x.template || '') },
        { h: 'Expires', f: (x) => esc(x.expires) }, { h: '', f: (x) => weakPill(x.weak) },
      ], certs, 'No logon certificates are published on accounts.')}
      <h2>Certificate mappings</h2>
      ${table([{ h: 'Account', f: (x) => `<b>${esc(x.account)}</b> <span class="muted">${esc(x.kind)}</span>` }, { h: 'Mapping type', f: (x) => `<span class="mono">${esc(x.mapping)}</span>` },
        { h: 'Strength', f: (x) => (/^weak/.test(x.strength) ? pill('bad', x.strength) : /SHA-1/.test(x.strength) ? pill('warn', x.strength) : pill('ok', x.strength)) }], maps, 'No altSecurityIdentities certificate mappings.')}
      <h2>Windows Hello for Business and device keys</h2>
      <p class="muted" style="margin-top:0">From msDS-KeyCredentialLink. Windows Hello for Business uses RSA 2048 TPM keys and has no post-quantum option yet, so these are tracked rather than fixed.</p>
      ${table([{ h: 'Account', f: (x) => `<b>${esc(x.account)}</b> <span class="muted">${esc(x.kind)}</span>` }, { h: 'Key use', f: (x) => esc(x.usage) }, { h: 'Key', f: (x) => esc(x.key) },
        { h: 'Created', f: (x) => esc(x.created || '–') }, { h: '', f: (x) => weakPill(x.weak) }], keys, 'No Windows Hello, FIDO or device keys registered.')}
      <h2>PKINIT logons on DCs (last ${esc(d.eventDays)} days)</h2>
      ${arr(d.pkinitNotes).length ? `<p class="note">${arr(d.pkinitNotes).map(esc).join('<br>')}</p>` : ''}
      ${table([{ h: 'Account', f: (x) => `<b>${esc(x.account)}</b>` }, { h: 'DCs', f: (x) => esc(x.dcs) }, { h: 'Logons', num: true, f: (x) => num(x.logons) },
        { h: 'Issuer', f: (x) => esc(x.issuer) }, { h: 'Key', f: (x) => esc(x.key) }, { h: '', f: (x) => weakPill(x.weak) }], pk, 'No certificate (PKINIT) logons found in the readable DC logs.')}`;
  }
  const VIEWS = { pqc: pqcView, overview, ad: adView, connect: connectView, cloud: cloudView, overlap: overlapView, expected: expectedView, rules: rulesView, compare: compareView, hardening: hardeningView,
    start: () => window.Ad360NewHire.start(), setup: () => window.Ad360NewHire.setup(), feedback: () => window.Ad360NewHire.feedback(),
    gpo: () => window.Ad360GpoBaseline.page() };

  // ---------- data + chrome ----------
  const dotHtml = (p) => {
    const d = p.data && state.data[p.data]; const w = d && worst(d.findings);
    return w === 'bad' || w === 'warn' ? `<span class="dot" style="background:var(--${w})" title="${w === 'bad' ? 'Has problems' : 'Has warnings'}"></span>` : '';
  };
  const href = (tab, sec) => `#${tab}${sec ? `/${sec}` : ''}`;
  function renderNav() {
    const cur = parseHash();
    const closed = store.get('ad360-nav-closed', []);
    const pageLi = (p) => `<li class="${p.tab === state.tab ? 'current' : ''}">
      <a href="${href(p.tab)}"><span class="ico" aria-hidden="true" style="width:20px">${p.ico}</span><span class="lbl">${esc(p.label)}</span>${dotHtml(p)}</a>
      <button class="star" type="button" data-fav-tab="${p.tab}" data-fav-sec="" data-fav-label="${esc(p.label)}" aria-pressed="${isFav(p.tab, '')}" title="${isFav(p.tab, '') ? 'Remove from favorites' : 'Add to favorites'}">${isFav(p.tab, '') ? '★' : '☆'}</button></li>`;
    $('#navPages').innerHTML = GROUPS.map((g) => {
      const open = !closed.includes(g), id = `navsec-${slug(g)}`;
      return `<div class="navgroup"><button class="navlabel" type="button" data-nav-group="${esc(g)}" aria-expanded="${open}" aria-controls="${id}">${esc(g)}<span class="chev" aria-hidden="true">${open ? '▾' : '▸'}</span></button>
        <ul id="${id}"${open ? '' : ' hidden'}>${PAGES.filter((p) => p.group === g).map(pageLi).join('')}</ul></div>`;
    }).join('');
    const favItem = (f) => { const on = f.tab === cur.tab && (f.sec || '') === cur.sec; return { on, html: esc(f.label) }; };
    $('#navFavs').innerHTML = `<div class="navlabel">Favorites</div>${favs.length ? `<ul>${favs.map((f) => { const it = favItem(f); return `<li class="${it.on ? 'current' : ''}"><a href="${href(f.tab, f.sec)}"><span class="ico" aria-hidden="true" style="width:20px;color:#e0a100">★</span><span class="lbl" title="${it.html}">${it.html}</span></a>
      <button class="star" type="button" data-fav-tab="${f.tab}" data-fav-sec="${esc(f.sec)}" data-fav-label="${esc(f.label)}" aria-pressed="true" title="Remove from favorites">★</button></li>`; }).join('')}</ul>` : '<div class="empty-favs">Star a page here, or a section heading on any page, to pin it.</div>'}`;
    $('#favbar').innerHTML = favs.length
      ? favs.map((f) => `<a href="${href(f.tab, f.sec)}" class="${favItem(f).on ? 'current' : ''}"><span class="fs" aria-hidden="true">★</span>${esc(f.label)}</a>`).join('')
      : (document.body.classList.contains('nav-hidden') ? '<span class="hint">No favorites yet. Show the pane (☰) and star a page or section.</span>' : '');
  }
  // Give every section heading an id and a star so sections can be favorited and linked to.
  function decorateSections() {
    document.querySelectorAll('#view h2').forEach((h) => {
      let title = h.dataset.title;
      if (!title) { title = (h.firstChild?.textContent || h.textContent).trim(); h.dataset.title = title; h.id = `sec-${slug(title)}`; }
      const s = slug(title), on = isFav(state.tab, s);
      let b = h.querySelector('.star');
      if (!b) { b = document.createElement('button'); b.type = 'button'; b.className = 'star'; h.appendChild(b); }
      Object.assign(b.dataset, { favTab: state.tab, favSec: s, favLabel: `${pageLabel(state.tab)} › ${title}` });
      b.setAttribute('aria-pressed', String(on)); b.title = on ? 'Remove from favorites' : 'Add this section to favorites'; b.textContent = on ? '★' : '☆';
    });
  }
  function scrollToSection(sec, flash) {
    if (!sec) return false;
    const h = document.getElementById(`sec-${sec}`);
    if (!h) return false;
    h.scrollIntoView({ block: 'start' });
    if (flash) { h.classList.remove('flash'); void h.offsetWidth; h.classList.add('flash'); }
    return true;
  }
  function render() {
    renderNav();
    const y = window.scrollY;
    try { $('#view').innerHTML = (VIEWS[state.tab] || overview)(); } catch (e) { $('#view').innerHTML = `<div class="empty err">Could not render this view: ${esc(e.message)}</div>`; console.error(e); }
    decorateSections();
    window.scrollTo(0, y);
  }
  function chrome() {
    const st = state.status, s = state.data.summary;
    $('#sub').textContent = `${s?.server || st?.server || ''} · ${state.data['ad-layout']?.forest?.name || ''} · Graph ${st?.graph?.signedIn ? `signed in (${st.graph.account})` : 'not signed in'}`;
    $('#freshness').textContent = st?.collecting ? 'Collecting…' : s ? `Updated ${ago(s.collectedAt)}` : '';
    $('#refresh').disabled = !!st?.collecting;
  }
  async function load() {
    try {
      state.status = await (await fetch('/api/status', { cache: 'no-store' })).json();
      const sum = await fetch('/data/summary.json', { cache: 'no-store' });
      if (sum.ok) {
        const s = await sum.json();
        if (s.collectedAt !== state.stamp) {
          const all = await Promise.all(NAMES.map((n) => fetch(`/data/${n}.json`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null)).catch(() => null)));
          NAMES.forEach((n, i) => (state.data[n] = all[i]));
          const first = !state.stamp;
          state.data.summary = s; state.stamp = s.collectedAt;
          render();
          if (first) scrollToSection(parseHash().sec, true);
        }
      } else if (!state.stamp) render();
    } catch (e) { $('#freshness').textContent = 'ad360 server not reachable'; }
    chrome();
  }

  function navigate(flash) {
    const h = parseHash();
    if (h.tab !== state.tab || !$('#view').children.length) { state.tab = h.tab; window.scrollTo(0, 0); render(); } else renderNav();
    if (!scrollToSection(h.sec, flash) && !h.sec) window.scrollTo(0, 0);
  }
  window.addEventListener('hashchange', () => navigate(true));
  // Clicking a link to the page you're already on (same hash) should still jump to its section.
  document.addEventListener('click', (e) => {
    const grp = e.target.closest('[data-nav-group]');
    if (grp) {
      const g = grp.dataset.navGroup, closed = store.get('ad360-nav-closed', []);
      store.set('ad360-nav-closed', closed.includes(g) ? closed.filter((x) => x !== g) : [...closed, g]);
      renderNav(); document.querySelector(`[data-nav-group="${g}"]`)?.focus(); return;
    }
    const star = e.target.closest('.star');
    if (star) { e.preventDefault(); toggleFav(star.dataset.favTab, star.dataset.favSec, star.dataset.favLabel); return; }
    const a = e.target.closest('a[href^="#"]');
    if (a && a.getAttribute('href') === location.hash) { e.preventDefault(); navigate(true); }
  });

  // Hide or show the left pane; remembered between visits. Shortcut: [
  function setNav(hidden) {
    document.body.classList.toggle('nav-hidden', hidden);
    $('#navToggle').setAttribute('aria-expanded', String(!hidden));
    $('#navToggle').title = hidden ? 'Show the left pane ( [ )' : 'Hide the left pane ( [ )';
    store.set('ad360-nav-hidden', hidden);
    renderNav();
  }
  $('#navToggle').addEventListener('click', () => setNav(!document.body.classList.contains('nav-hidden')));
  document.addEventListener('keydown', (e) => {
    if (e.key === '[' && !e.ctrlKey && !e.metaKey && !e.altKey && !/input|textarea|select/i.test(e.target.tagName)) setNav(!document.body.classList.contains('nav-hidden'));
  });
  setNav(store.get('ad360-nav-hidden', false));
  $('#refresh').addEventListener('click', async () => { $('#refresh').disabled = true; await fetch('/api/refresh', { method: 'POST', headers: { 'X-Ad360': '1' } }); setTimeout(load, 800); });
  const savedTheme = localStorage.getItem('ad360-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = savedTheme;
  $('#theme').addEventListener('click', () => { const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = t; localStorage.setItem('ad360-theme', t); });

  load();
  setInterval(load, 5000);
  setInterval(chrome, 1000);
})();
