// host-guard dashboard. Reads /api/status (the session's own JSON) and draws it with Apache ECharts.
// Every value is set with textContent or as a chart value, never as HTML. Changes (ban, unban,
// fix, hold, sources) are plain form posts to the panel, which asks for a code from the admin's
// mailbox before anything happens on the server.
'use strict';
(function () {
  const CSRF = document.body.dataset.csrf;
  const C = {crit: '#ff4d5e', high: '#ff9f43', mod: '#f7c948', low: '#3ecf8e', info: '#5ab0ff', muted: '#8796b0',
    line: '#24314d', text: '#dbe4f3'};
  const SERIES = ['#3b8cff', '#ff9f43', '#3ecf8e', '#c77dff', '#ff4d5e', '#f7c948', '#2ec4c4', '#ff6fb5', '#8fa3ff'];
  const TITLES = {overview: 'Overview', threats: 'Threat hunting', vulns: 'Vulnerabilities', bulletins: 'Bulletins',
    integrity: 'Integrity', sources: 'Sources', activity: 'Mail activity', mail: 'Mail and alerting'};
  let S = null, view = 'overview', active = false, charts = [], jailFilter = '';

  // ------------------------------------------------------------ small DOM helpers (text only)
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
      else el.setAttribute(k, v);
    }
    for (const k of kids.flat()) {
      if (k === null || k === undefined || k === false) continue;
      el.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
    return el;
  }
  function link(url, text) {
    const u = String(url || '');
    if (!/^https:\/\//.test(u)) return h('span', {}, text || u);
    return h('a', {href: u, target: '_blank', rel: 'noopener noreferrer'}, text || u);
  }
  function when(t) {
    if (!t) return '';
    const d = new Date(Number(t) * 1000);
    return isNaN(d) ? String(t) : d.toLocaleString([], {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'});
  }
  function ago(t) {
    const s = Date.now() / 1000 - Number(t || 0);
    if (s < 90) return Math.round(s) + ' s ago';
    if (s < 5400) return Math.round(s / 60) + ' min ago';
    if (s < 172800) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' days ago';
  }
  function bytes(n) {
    n = Number(n || 0);
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return n.toFixed(i ? 1 : 0) + ' ' + u[i];
  }
  function form(action, fields, label, cls) {
    const f = h('form', {method: 'post', action: action, class: 'inline'},
      h('input', {type: 'hidden', name: 'csrf', value: CSRF}));
    for (const [k, v] of Object.entries(fields)) f.append(h('input', {type: 'hidden', name: k, value: String(v)}));
    f.append(h('button', {class: cls || ''}, label));
    return f;
  }
  function card(title, span, ...kids) { return h('div', {class: 'card ' + (span || 's12')}, h('h2', {}, title), ...kids); }
  function table(head, rows, empty) {
    if (!rows.length) return h('div', {class: 'empty'}, empty || 'Nothing here.');
    return h('div', {class: 'scroll'}, h('table', {}, h('tr', {}, head.map(x => h('th', {}, x))),
      rows.map(r => h('tr', {}, r.map(c => h('td', {}, c))))));
  }
  function kpi(label, value, cls, go) {
    const el = h('div', {class: 'kpi ' + (cls || ''), 'data-go': go || null}, h('b', {}, value), h('span', {}, label));
    if (go) el.addEventListener('click', () => { location.hash = go; });
    return el;
  }

  // ------------------------------------------------------------ charts
  function chart(cls, option, onClick) {
    const el = h('div', {class: 'chart ' + (cls || '')});
    requestAnimationFrame(() => {
      if (!window.echarts) { el.textContent = 'The chart library did not load.'; return; }
      const c = echarts.init(el, null, {renderer: 'canvas'});
      c.setOption(Object.assign({animation: false, backgroundColor: 'transparent', textStyle: {color: C.text}, color: SERIES,
        tooltip: {trigger: 'item', backgroundColor: '#0d1627', borderColor: C.line, textStyle: {color: C.text}}}, option));
      if (onClick) c.on('click', onClick);
      charts.push(c);
    });
    return el;
  }
  const axis = {axisLine: {lineStyle: {color: C.line}}, axisLabel: {color: C.muted}, splitLine: {lineStyle: {color: C.line}}};
  function donut(data, onClick) {
    const val = Object.fromEntries(data.map(d => [d.name, d.value]));
    return chart('', {legend: {bottom: 0, textStyle: {color: C.muted}, type: 'scroll', formatter: n => n + ': ' + val[n]},
      series: [{type: 'pie', radius: ['45%', '70%'], center: ['50%', '44%'], itemStyle: {borderColor: '#121b2e', borderWidth: 2},
        label: {show: false}, emphasis: {label: {show: true, color: '#fff', fontSize: 14, formatter: '{b}\n{c}'}},
        data: data}]}, onClick);
  }
  function gauge(name, value, max, unit, warn, bad) {
    const v = Math.max(0, Math.min(max, Number(value) || 0));
    return chart('short', {series: [{type: 'gauge', min: 0, max: max, radius: '95%', center: ['50%', '60%'],
      startAngle: 200, endAngle: -20, progress: {show: true, width: 12},
      itemStyle: {color: v >= bad ? C.crit : v >= warn ? C.high : C.low},
      axisLine: {lineStyle: {width: 12, color: [[1, C.line]]}}, axisTick: {show: false}, splitLine: {show: false},
      axisLabel: {show: false}, pointer: {show: false}, anchor: {show: false},
      title: {offsetCenter: [0, '38%'], color: C.muted, fontSize: 12},
      detail: {valueAnimation: true, offsetCenter: [0, '0%'], fontSize: 22, color: '#fff', formatter: '{value}' + unit},
      data: [{value: Math.round(v), name: name}]}]});
  }

  // ------------------------------------------------------------ data helpers
  const G = () => (S && S.gui) || {};
  function banLog() { return (G().ban_log || []).slice().sort((a, b) => b.at - a.at); }
  function bannedNow() {
    const out = [];
    for (const [j, v] of Object.entries(G().jails || {})) for (const ip of v.ips || []) out.push({jail: j, ip: ip});
    return out;
  }
  function since(list, sec) { const t = Date.now() / 1000 - sec; return list.filter(x => Number(x.at) >= t); }

  // ------------------------------------------------------------ views
  function overview() {
    const g = G(), host = g.host || {}, adv = S.advisories || [], log = banLog();
    const tiers = (g.shield || {}).tiers || {};
    const crit = adv.filter(a => a.tier === 'Critical').length, mod = adv.filter(a => a.tier === 'Moderate').length;
    const bul30 = since(g.bulletins || [], 30 * 86400);
    const ev24 = since(g.events || [], 86400);
    const lynis = Number(((S.scan || {}).lynis) || 0);
    const probs = (S.open_problems || []).length;
    const now = bannedNow().length;
    const out = [h('div', {class: 'kpis'},
      kpi('Open problems', probs, probs ? 'crit' : 'ok'),
      kpi('Banned now', now, now ? 'warn' : '', 'threats'),
      kpi('Bans in 24 h', since(log, 86400).length, '', 'threats'),
      kpi('Host events 24 h', ev24.length, ev24.length ? 'warn' : 'ok', 'integrity'),
      kpi('Critical findings', crit, crit ? 'crit' : 'ok', 'vulns'),
      kpi('Moderate findings', mod, mod ? 'warn' : '', 'vulns'),
      kpi('Bulletins 30 days', bul30.length, bul30.some(b => b.made && b.made.length) ? 'crit' : '', 'bulletins'),
      kpi('Lynis hardening', lynis || '-', lynis >= 75 ? 'ok' : lynis ? 'warn' : ''))];
    // bans per hour for 7 days, stacked by jail
    const hours = [], start = Math.floor(Date.now() / 3600000) - 167;
    for (let i = 0; i < 168; i++) hours.push(new Date((start + i) * 3600000).toLocaleString([], {weekday: 'short', hour: '2-digit'}));
    const jails = [...new Set(log.map(b => b.jail).concat(Object.keys(g.jails || {})))];
    const per = Object.fromEntries(jails.map(j => [j, new Array(168).fill(0)]));
    for (const b of log) { const i = Math.floor(b.at / 3600) - start; if (i >= 0 && i < 168) per[b.jail][i]++; }
    const grid = h('div', {class: 'grid'});
    grid.append(card('Bans, last 7 days (per hour)', 's8', chart('', {tooltip: {trigger: 'axis'},
      legend: {top: 0, textStyle: {color: C.muted}}, grid: {left: 36, right: 12, top: 30, bottom: 50},
      dataZoom: [{type: 'inside'}, {type: 'slider', height: 16, bottom: 8, borderColor: C.line}],
      xAxis: Object.assign({type: 'category', data: hours}, axis), yAxis: Object.assign({type: 'value', minInterval: 1}, axis),
      series: jails.map(j => ({name: j, type: 'bar', stack: 'b', data: per[j], barMaxWidth: 10}))})));
    grid.append(card('Banned now, by jail', 's4', donut(Object.entries(g.jails || {}).map(([j, v]) => ({name: j, value: v.now})),
      p => { jailFilter = p.name; location.hash = 'threats'; })));
    grid.append(card('Load', 's3', gauge('of ' + (host.cpus || 1) + ' CPU', 100 * (host.load1 || 0) / (host.cpus || 1), 200, '%', 70, 100)));
    grid.append(card('Memory used', 's3', gauge(bytes(host.mem_total - host.mem_avail) + ' of ' + bytes(host.mem_total),
      host.mem_total ? 100 * (1 - host.mem_avail / host.mem_total) : 0, 100, '%', 80, 92)));
    grid.append(card('Disk used', 's3', gauge(bytes(host.disk_used) + ' of ' + bytes(host.disk_total),
      host.disk_total ? 100 * host.disk_used / host.disk_total : 0, 100, '%', 80, 90)));
    grid.append(card('Lynis hardening index', 's3', gauge('weekly scan', lynis, 100, '', 101, 101)));
    // attack heat map: weekday x hour of every ban in the log
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'], heat = {};
    for (const b of log) { const d = new Date(b.at * 1000), k = d.getDay() + ':' + d.getHours(); heat[k] = (heat[k] || 0) + 1; }
    const hm = Object.entries(heat).map(([k, v]) => { const [d, hr] = k.split(':').map(Number); return [hr, d, v]; });
    grid.append(card('When attacks come (bans by weekday and hour)', 's7', chart('', {tooltip: {position: 'top'},
      grid: {left: 44, right: 12, top: 10, bottom: 78},
      xAxis: Object.assign({type: 'category', data: [...Array(24).keys()].map(String), splitArea: {show: true}}, axis),
      yAxis: Object.assign({type: 'category', data: days}, axis),
      visualMap: {min: 0, max: Math.max(1, ...hm.map(x => x[2])), calculable: true, orient: 'horizontal', left: 'center',
        bottom: 0, itemHeight: 120, itemWidth: 10, textStyle: {color: C.muted}, inRange: {color: ['#13203a', '#3b8cff', '#ff9f43', '#ff4d5e']}},
      series: [{type: 'heatmap', data: hm, emphasis: {itemStyle: {borderColor: '#fff', borderWidth: 1}}}]})));
    // most banned addresses
    const top = {};
    for (const b of log) top[b.ip] = (top[b.ip] || 0) + 1;
    const topList = Object.entries(top).sort((a, b) => b[1] - a[1]).slice(0, 10).reverse();
    grid.append(card('Most banned addresses', 's5', chart('', {tooltip: {trigger: 'axis'}, grid: {left: 120, right: 20, top: 10, bottom: 24},
      xAxis: Object.assign({type: 'value', minInterval: 1}, axis), yAxis: Object.assign({type: 'category', data: topList.map(x => x[0])}, axis),
      series: [{type: 'bar', data: topList.map(x => x[1]), itemStyle: {color: C.high}, barMaxWidth: 14}]})));
    grid.append(card('Open findings by tier', 's4', donut(['Critical', 'Moderate', 'Low'].filter(t => tiers[t]).map(t =>
      ({name: t, value: tiers[t], itemStyle: {color: t === 'Critical' ? C.crit : t === 'Moderate' ? C.high : C.low}})),
      () => { location.hash = 'vulns'; })));
    grid.append(card('Open problems', 's4', table(['Since', 'Problem'], (S.open_problems || []).map(p => [when(p.at), p.subject || p.key]),
      'No open problems.')));
    // every job host-guard runs: when it last ran and what it found (the classic page's sections)
    const jobs = [['health', 'Health'], ['watch', 'Intrusion watch'], ['backup', 'Backup'], ['restore_test', 'Restore test'],
      ['scan', 'Scan'], ['feeds', 'Early warning'], ['lockdown', 'Lockdown']];
    const detail = v => Object.entries(v || {}).filter(([k, x]) => k !== 'at' && (typeof x !== 'object' || x === null))
      .slice(0, 5).map(([k, x]) => k.replace(/_/g, ' ') + ': ' + x).join(', ');
    grid.append(card('System status', 's8', table(['Job', 'Last run', 'Result'], jobs.map(([k, name]) => {
      const v = S[k];
      if (k === 'lockdown') return [name, '', v ? h('span', {class: 'tag crit'}, 'ON: ' + (typeof v === 'object' ? detail(v) : v)) : h('span', {class: 'tag ok'}, 'off')];
      return [name, v && v.at ? ago(v.at) : h('span', {class: 'muted'}, 'not run yet'), detail(v)];
    }))));
    grid.append(card('Recent mails', 's4', table(['When', 'Subject'], (S.mails || []).slice().sort((a, b) => b.at - a.at).slice(0, 8)
      .map(m => [when(m.at), m.subject || '']), 'No mails yet.')));
    grid.append(card('Latest host events', 's4', table(['When', 'Event'], (g.events || []).slice(-8).reverse().map(e => [when(e.at), e.text]),
      'No intrusion signs or host changes recorded.')));
    out.push(grid);
    return out;
  }

  function threats() {
    const g = G(), log = banLog(), now = bannedNow();
    const filt = h('input', {class: 'filter', placeholder: 'Filter by address or jail', value: jailFilter});
    const body = h('div');
    function draw() {
      const q = filt.value.trim().toLowerCase();
      body.replaceChildren(table(['Jail', 'Address', ''], now.filter(b => !q || b.jail.toLowerCase().includes(q) || b.ip.includes(q))
        .map(b => [b.jail, b.ip, form('/change', {action: 'unban', jail: b.jail, ip: b.ip}, 'Unban', 'ghost')]), 'Nobody is banned.'));
    }
    filt.addEventListener('input', draw);
    draw();
    const jailSel = h('select', {name: 'jail'}, Object.keys(g.jails || {}).map(j => h('option', {value: j}, j)));
    const ban = h('form', {method: 'post', action: '/change', class: 'row'}, h('input', {type: 'hidden', name: 'csrf', value: CSRF}),
      h('input', {type: 'hidden', name: 'action', value: 'ban'}), h('label', {}, 'Jail', jailSel),
      h('label', {}, 'Address', h('input', {name: 'ip', required: 'required', maxlength: '45', placeholder: '203.0.113.7'})),
      h('button', {class: 'danger'}, 'Ban'));
    const days = [...Array(30).keys()].map(i => { const d = new Date(Date.now() - (29 - i) * 86400000); return d.toISOString().slice(0, 10); });
    const jails = [...new Set(log.map(b => b.jail))];
    const per = Object.fromEntries(jails.map(j => [j, Object.fromEntries(days.map(d => [d, 0]))]));
    for (const b of log) { const d = new Date(b.at * 1000).toISOString().slice(0, 10); if (d in per[b.jail]) per[b.jail][d]++; }
    const grid = h('div', {class: 'grid'},
      card('Jails', 's4', table(['Jail', 'Banned now', 'Banned in total'], Object.entries(g.jails || {}).map(([j, v]) => [j, v.now, v.total]),
        'fail2ban reports no jails.')),
      card('Bans per day, 30 days', 's8', chart('', {tooltip: {trigger: 'axis'}, legend: {top: 0, textStyle: {color: C.muted}},
        grid: {left: 36, right: 12, top: 30, bottom: 30}, xAxis: Object.assign({type: 'category', data: days.map(d => d.slice(5))}, axis),
        yAxis: Object.assign({type: 'value', minInterval: 1}, axis),
        series: jails.map(j => ({name: j, type: 'line', smooth: true, areaStyle: {opacity: .15}, data: days.map(d => per[j][d])}))})),
      card('Banned now', 's7', filt, body),
      card('Ban an address', 's5', ban, h('p', {class: 'muted'}, 'Every ban and unban asks for a fresh code from your mailbox, ' +
        'and every admin is mailed about it. Private, local and reserved addresses are refused.')),
      card('Ban history (newest first)', 's12', table(['When', 'Jail', 'Address'], log.slice(0, 300).map(b => [when(b.at), b.jail, b.ip]),
        'No bans recorded yet.')));
    return [grid];
  }

  function vulns() {
    const g = G(), adv = S.advisories || [], st = (g.shield || {}).statuses || {}, ap = S.approvals || {};
    const rows = adv.map(a => [h('span', {class: 'tag ' + a.tier}, a.tier), h('div', {}, h('b', {}, a.name), ' on ', a.where,
      h('div', {class: 'muted'}, a.vuln, ' . ', a.status, a.held_by ? ' by ' + a.held_by : '',
        a.due && a.status === 'open' ? ', automatic fix ' + when(a.due) : '')),
      a.fixable ? h('span', {}, form('/change', {action: 'approve', verb: 'fix', target: a.id, what: a.name + ': ' + a.vuln}, 'Fix now'),
        ['open', 'not applied'].includes(a.status) ? form('/change', {action: 'approve', verb: 'hold', target: a.id,
          what: a.name + ': ' + a.vuln}, 'Hold', 'ghost') : '') : h('span', {class: 'muted'}, 'fixed by hand')]);
    const grid = h('div', {class: 'grid'},
      card('Findings by status', 's6', chart('', {tooltip: {trigger: 'axis'}, grid: {left: 90, right: 20, top: 10, bottom: 24},
        xAxis: Object.assign({type: 'value', minInterval: 1}, axis), yAxis: Object.assign({type: 'category', data: Object.keys(st)}, axis),
        series: [{type: 'bar', data: Object.values(st), itemStyle: {color: C.info}, barMaxWidth: 16}]})),
      card('Open findings by tier', 's6', donut(Object.entries((g.shield || {}).tiers || {}).map(([t, v]) =>
        ({name: t, value: v, itemStyle: {color: t === 'Critical' ? C.crit : t === 'Moderate' ? C.high : C.low}})))),
      card('Open Critical and Moderate findings', 's12', table(['Tier', 'Finding', ''], rows, 'None open.')),
      card('Waiting for approval', 's6', table(['Action', 'What', 'Approved'], (ap.waiting || []).map(w => [w.action + ' ' + w.target,
        w.summary, (w.approvals || []).length + ' of ' + w.need]), 'Nothing waits.')),
      card('Approvals log', 's6', table(['When', 'How', 'Who', 'Action', 'Result'], (ap.log || []).slice().reverse().map(x =>
        [when(x.at), x.channel, x.by, x.action + ' ' + x.target, x.result]), 'Nothing yet.')));
    if (S.reboot_needed) grid.prepend(card('Reboot needed', 's12', h('p', {}, 'Security updates need a reboot. It happens in the ' +
      'maintenance window after a backup; to reboot now, two admins approve.'),
      form('/change', {action: 'approve', verb: 'reboot', target: 'now'}, 'Approve a reboot now', 'danger')));
    return [grid];
  }

  function bulletins() {
    const list = (G().bulletins || []).slice().sort((a, b) => b.at - a.at);
    const srcs = [...new Set(list.map(b => b.source))];
    const pts = list.map(b => ({value: [b.at * 1000, b.source, b.top || 0], name: b.title,
      itemStyle: {color: (b.made || []).length ? C.crit : b.platform ? C.high : C.info}}));
    const grid = h('div', {class: 'grid'},
      card('Bulletins over time (red: acted on, orange: about this platform, blue: names software here)', 's12',
        chart('tall', {tooltip: {formatter: p => p.name}, grid: {left: 200, right: 20, top: 10, bottom: 50},
          dataZoom: [{type: 'inside', filterMode: 'none'}, {type: 'slider', height: 16, bottom: 8, filterMode: 'none'}],
          xAxis: Object.assign({type: 'time', min: v => v.min - 86400000, max: v => v.max + 86400000}, axis),
          yAxis: Object.assign({type: 'category', data: srcs}, axis),
          series: [{type: 'scatter', data: pts, symbolSize: v => 9 + Math.min(14, (v[2] || 0) * 1.4)}]},
          p => { const b = list[p.dataIndex]; if (b && /^https:\/\//.test(b.link || '')) window.open(b.link, '_blank', 'noopener,noreferrer'); })),
      card('Bulletins', 's12', table(['When', 'Source', 'Bulletin', 'What it means here'], list.map(b => [when(b.at), b.source,
        h('div', {}, link(b.link, b.title), h('div', {class: 'muted'}, (b.summary || '').slice(0, 220)),
          (b.cves || []).slice(0, 6).map(c => h('span', {class: 'tag'}, c))),
        h('div', {}, (b.made || []).length ? h('span', {class: 'tag crit'}, 'finding made') : '',
          b.platform ? h('span', {class: 'tag warn'}, 'this platform') : '', b.action ? h('span', {class: 'tag'}, 'action advised') : '',
          (b.named || []).map(n => h('span', {class: 'tag ok'}, n)), (b.made || []).map(m => h('div', {class: 'muted'}, m)))]),
        'No cloud, provider or vendor bulletins about this server yet. They are read on every shield run.')));
    return [grid];
  }

  function integrity() {
    const g = G();
    return [h('div', {class: 'grid'},
      card('Intrusion signs and host changes', 's7', table(['When', 'Event'], (g.events || []).slice().reverse().map(e => [when(e.at), e.text]),
        'Nothing recorded.')),
      card('Files changed by updates (no alert)', 's5', table(['When', 'File', 'Why'], (g.explained || []).slice().reverse().map(e =>
        [when(e.at), e.file, e.why]), 'Nothing recorded.')))];
  }

  function sources() {
    const list = S.sources || [];
    const kinds = {};
    for (const s of list) kinds[s.kind] = (kinds[s.kind] || 0) + 1;
    const failing = list.filter(s => s.failing).length;
    const add = h('form', {method: 'post', action: '/sources/change', class: 'row'}, h('input', {type: 'hidden', name: 'csrf', value: CSRF}),
      h('input', {type: 'hidden', name: 'action', value: 'add'}),
      h('label', {}, 'Name', h('input', {name: 'name', required: 'required', maxlength: '80'})),
      h('label', {}, 'Address (https)', h('input', {name: 'url', type: 'url', required: 'required', maxlength: '400', placeholder: 'https://', size: '40'})),
      h('label', {}, 'What it is', h('select', {name: 'fmt'}, h('option', {value: 'feed'}, 'RSS or Atom feed'), h('option', {value: 'page'}, 'web page'))),
      h('button', {}, 'Add'));
    return [h('div', {class: 'grid'},
      card('Sources by kind', 's4', donut(Object.entries(kinds).map(([k, v]) => ({name: k, value: v})))),
      card('Reading', 's4', donut([{name: 'reading', value: list.length - failing, itemStyle: {color: C.low}},
        {name: 'failing', value: failing, itemStyle: {color: C.crit}}])),
      card('Add a security reference you trust', 's4', add, h('p', {class: 'muted'}, 'A vendor, provider or research feed. ' +
        'Official sources decide; added ones are context for the advisory mails and never start a fix. Every change asks for a ' +
        'code from your mailbox. On the server: sudo hostguard sources add NAME URL [feed|page]')),
      card('Sources', 's12', table(['Kind', 'Source', 'Last read', ''], list.map(s => [h('span', {class: 'tag'}, s.kind),
        h('div', {}, s.name, h('div', {class: 'muted'}, s.url)),
        s.failing ? h('span', {class: 'err'}, 'failing: ' + (s.error || '')) : s.ok_at ? ago(s.ok_at) : 'not read yet',
        s.added ? form('/sources/change', {action: 'remove', id: s.id}, 'Remove', 'ghost') : h('span', {class: 'muted'}, 'built in')]))))];
  }

  function activity() {
    const mails = (S.mails || []).slice().sort((a, b) => b.at - a.at);
    const days = [...Array(14).keys()].map(i => new Date(Date.now() - (13 - i) * 86400000).toISOString().slice(0, 10));
    const cats = [...new Set(mails.map(m => m.category || 'other'))];
    const per = Object.fromEntries(cats.map(c => [c, Object.fromEntries(days.map(d => [d, 0]))]));
    for (const m of mails) { const d = new Date(m.at * 1000).toISOString().slice(0, 10); const c = m.category || 'other'; if (d in per[c]) per[c][d]++; }
    const lv = {};
    for (const m of mails) lv[m.level || 'info'] = (lv[m.level || 'info'] || 0) + 1;
    const col = {critical: C.crit, alert: C.high, warning: C.mod, info: C.info};
    return [h('div', {class: 'grid'},
      card('Mails per day by category, 14 days', 's8', chart('', {tooltip: {trigger: 'axis'}, legend: {top: 0, textStyle: {color: C.muted}, type: 'scroll'},
        grid: {left: 36, right: 12, top: 34, bottom: 26}, xAxis: Object.assign({type: 'category', data: days.map(d => d.slice(5))}, axis),
        yAxis: Object.assign({type: 'value', minInterval: 1}, axis),
        series: cats.map(c => ({name: c, type: 'bar', stack: 'm', data: days.map(d => per[c][d]), barMaxWidth: 22}))})),
      card('By level', 's4', donut(Object.entries(lv).map(([k, v]) => ({name: k, value: v, itemStyle: {color: col[k] || C.muted}})))),
      card('Mails sent', 's12', table(['When', 'Level', 'Category', 'Subject'], mails.map(m => [when(m.at),
        h('span', {class: 'tag ' + (m.level === 'critical' ? 'crit' : m.level === 'alert' ? 'warn' : '')}, m.level || ''), m.category || '', m.subject || '']),
        'No mails yet.')))];
  }

  function mail() {
    const m = S.mail_setup || {}, levels = m.levels || {}, names = m.names || {}, act = m.actions || {};
    const order = ['l1', 'l2', 'l3', 'report'];
    const lists = order.map(l => [names[l] || l, h('div', {}, (levels[l] || []).length ? (levels[l] || []).map(p =>
      h('div', {}, p.masked, ' ', form('/change', {action: 'recipient-remove', level: l, id: p.id}, 'Remove', 'ghost'))) :
      h('span', {class: 'muted'}, l === 'report' ? 'nobody: the report goes to L1' : 'nobody'))]);
    const add = h('form', {method: 'post', action: '/change', class: 'row'}, h('input', {type: 'hidden', name: 'csrf', value: CSRF}),
      h('input', {type: 'hidden', name: 'action', value: 'recipient-add'}),
      h('label', {}, 'List', h('select', {name: 'level'}, order.map(l => h('option', {value: l}, names[l] || l)))),
      h('label', {}, 'Address', h('input', {name: 'email', type: 'email', required: 'required', maxlength: '254', size: '30'})),
      h('button', {}, 'Add'));
    const smtp = h('form', {method: 'post', action: '/change', class: 'row', autocomplete: 'off'},
      h('input', {type: 'hidden', name: 'csrf', value: CSRF}), h('input', {type: 'hidden', name: 'action', value: 'smtp'}),
      h('label', {}, 'Mail server', h('input', {name: 'host', value: m.smtp_host || 'smtp.gmail.com', required: 'required', maxlength: '253'})),
      h('label', {}, 'Port', h('select', {name: 'port'}, ['587', '465', '25', '2525'].map(p =>
        h('option', {value: p, selected: p === String(m.smtp_port || '587') ? 'selected' : null}, p)))),
      h('label', {}, 'Account (full address)', h('input', {name: 'user', type: 'email', required: 'required', maxlength: '254', size: '28'})),
      h('label', {}, 'App password (empty keeps it)', h('input', {name: 'secret', type: 'password', autocomplete: 'new-password', maxlength: '200'})),
      h('button', {}, 'Save'));
    const test = h('form', {method: 'post', action: '/mail/test', class: 'inline'}, h('input', {type: 'hidden', name: 'csrf', value: CSRF}),
      h('button', {class: 'ghost'}, 'Send a test to every list'));
    const sev = [['critical', 'P1 Critical', 'L1 + L2 + L3', C.crit], ['alert', 'P2 Attention', 'L1 + L2', C.high],
      ['info', 'P3 Info', 'L1', C.info], ['daily', 'Daily report', 'report list (or L1)', C.muted], ['resolved', 'Resolved', 'as the problem', C.low]];
    return [h('div', {class: 'grid'},
      card('Severity, who is mailed, what to do', 's12', table(['Severity', 'Mailed to', 'What to do'], sev.map(x =>
        [h('span', {class: 'tag ' + (x[0] === 'critical' ? 'crit' : x[0] === 'alert' ? 'warn' : '')}, x[1]), x[2], act[x[0]] || '']))),
      card('Mail lists', 's7', table(['List', 'Addresses (masked)'], lists), add,
        h('p', {class: 'muted'}, 'L1 signs in to this dashboard and gets every mail. Every change asks for a code from your mailbox, ' +
          'and every list is told about it. L1 can never be emptied.'), test),
      card('Outgoing mail (Gmail or any SMTP server)', 's5', h('p', {}, (m.account || 'no account') + ' through ' +
        (m.smtp_host || '?') + ':' + (m.smtp_port || '?')), h('p', {class: m.password_set ? 'note' : 'err'},
        m.password_set ? 'App password set' + (m.password_changed ? ', changed ' + when(m.password_changed) : '') : 'No app password set'),
        smtp, h('p', {class: 'muted'}, 'Rotating: make a new app password (Google Account, Security, 2-Step Verification, App passwords), ' +
          'paste it here, confirm with the mailed code. A test mail goes out through the new settings at once; if it fails, the old ' +
          'settings come back. The password goes straight to the server and is never shown again. Then remove the old app password ' +
          'in your Google Account.')))];
  }

  const VIEWS = {overview, threats, vulns, bulletins, integrity, sources, activity, mail};

  // ------------------------------------------------------------ frame
  function render() {
    for (const c of charts) c.dispose();
    charts = [];
    const app = document.getElementById('app');
    document.getElementById('title').textContent = TITLES[view];
    for (const a of document.querySelectorAll('nav a[data-view]')) a.classList.toggle('on', a.dataset.view === view);
    if (!S) return;
    const g = G(), p = g.platform || {};
    document.getElementById('platform').textContent = [p.name || p.cloud, p.region, p.type].filter(Boolean).join(' . ') || 'platform not known yet';
    const age = Date.now() / 1000 - Number(S.generated || 0);
    const fresh = document.getElementById('fresh');
    fresh.textContent = 'status ' + ago(S.generated);
    fresh.className = age > 600 ? 'err' : 'muted';
    try {
      app.replaceChildren(...VIEWS[view]());
    } catch (e) {
      app.replaceChildren(h('p', {class: 'err'}, 'This view could not be drawn: ' + e.message));
    }
  }
  async function load() {
    try {
      const r = await fetch('/api/status', {credentials: 'same-origin', cache: 'no-store', headers: active ? {'X-HG-Active': '1'} : {}});
      active = false;
      if (r.status === 401) { location.href = '/login'; return; }
      if (!r.ok) throw new Error('HTTP ' + r.status);
      S = await r.json();
      const f = document.activeElement;
      if (f && document.getElementById('app').contains(f) && /^(INPUT|SELECT|TEXTAREA)$/.test(f.tagName)) {
        document.getElementById('fresh').textContent = 'status ' + ago(S.generated) + ' (redraws when you leave the form)';
        return;                                         // never wipe what the admin is typing
      }
      render();
    } catch (e) {
      document.getElementById('fresh').textContent = 'cannot reach the panel (' + e.message + ')';
    }
  }
  function route() {
    const v = location.hash.slice(1);
    view = VIEWS[v] ? v : 'overview';
    if (view !== 'threats') jailFilter = '';
    render();
  }
  for (const ev of ['mousemove', 'keydown', 'click', 'scroll', 'touchstart']) addEventListener(ev, () => { active = true; }, {passive: true});
  addEventListener('hashchange', route);
  addEventListener('resize', () => charts.forEach(c => c.resize()));
  route();
  load();
  setInterval(() => { if (!document.hidden) load(); }, 30000);
})();
