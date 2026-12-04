/* ==========================================================================
   SCAM PALADIN — Interactive Frontend Application
   ========================================================================== */

(() => {
  'use strict';

  // --------------------------------------------------------------------------
  // State & Seed Data
  // --------------------------------------------------------------------------
  const state = {
    activeRoute: 'dashboard',
    activeRange: '7d',
    recFilter: 'all',
    history: [
      {
        id: 'SCN-9042',
        payload: 'https://paypa1-security-update.xyz/login',
        channel: 'URL',
        score: 94,
        verdict: 'malicious',
        timestamp: '2 mins ago',
        summary: 'Lookalike domain (typosquatting) targeting PayPal credentials on a newly registered .xyz TLD.',
        indicators: ['Typosquatted Brand (paypa1)', 'Domain Age < 48h', 'Suspicious TLD (.xyz)', 'Credential Form Detected'],
        meta: { 'SSL Issuer': "Let's Encrypt (Free)", 'Domain Age': '1 day', 'Redirects': '2 hops', 'Server ASN': 'AS49505' }
      },
      {
        id: 'SCN-9041',
        payload: 'URGENT: Your bank account has been suspended. Verify at http://bit.ly/3x-urgent',
        channel: 'Message',
        score: 88,
        verdict: 'malicious',
        timestamp: '18 mins ago',
        summary: 'High-urgency smishing lure combining account suspension threat with an obfuscated shortlink.',
        indicators: ['Urgency Pressure Cue', 'Shortened URL Redirect', 'Financial Impersonation'],
        meta: { 'Tactic': 'Smishing / Account Takeover', 'Extracted Link': 'http://bit.ly/3x-urgent', 'Confidence': '97%' }
      },
      {
        id: 'SCN-9040',
        payload: 'Microsoft Security <alert@micr0soft-support.ru>',
        channel: 'Email',
        score: 91,
        verdict: 'malicious',
        timestamp: '1 hour ago',
        summary: 'Display-name spoofing with homoglyph domain (.ru) and failed SPF/DMARC authentication.',
        indicators: ['SPF Fail', 'DMARC Fail', 'Homoglyph Domain (micr0soft)', 'Foreign Mail Relay'],
        meta: { 'SPF': 'FAIL', 'DKIM': 'NONE', 'DMARC': 'FAIL', 'Return-Path': 'bounce@micr0soft-support.ru' }
      },
      {
        id: 'SCN-9039',
        payload: 'https://parking-fine-pay.cc/ticket/8812',
        channel: 'QR',
        score: 58,
        verdict: 'suspicious',
        timestamp: '3 hours ago',
        summary: 'Unverified municipal payment portal on a .cc domain; exercise caution before entering card details.',
        indicators: ['Unverified Payment Portal', 'Non-gov TLD (.cc)', 'Missing Organization EV Cert'],
        meta: { 'Payload Type': 'URI', 'Domain Age': '19 days', 'Sandbox Status': 'Blocked Auto-Open' }
      },
      {
        id: 'SCN-9038',
        payload: 'Your dentist appointment with Dr. Patel is confirmed for tomorrow at 2:30 PM.',
        channel: 'Message',
        score: 6,
        verdict: 'safe',
        timestamp: '5 hours ago',
        summary: 'Standard appointment reminder with no suspicious links, payment requests, or coercion patterns.',
        indicators: ['No External Links', 'No Urgency/Coercion', 'Clean Linguistic Profile'],
        meta: { 'Tactic': 'None Detected', 'Confidence': '99%' }
      },
      {
        id: 'SCN-9037',
        payload: 'https://github.com/security',
        channel: 'URL',
        score: 4,
        verdict: 'safe',
        timestamp: 'Yesterday',
        summary: 'Verified high-reputation domain with valid TLS certificate and established history.',
        indicators: ['Verified Reputation', 'Valid TLS 1.3', 'Zero Blacklist Hits'],
        meta: { 'SSL Issuer': 'DigiCert Inc', 'Domain Age': '17+ years', 'Redirects': '0 hops', 'Server ASN': 'AS36459' }
      }
    ],
    recommendations: [
      {
        id: 'REC-1',
        title: 'Enable Phishing-Resistant MFA (Passkeys / FIDO2)',
        description: 'Detected 2 credential-harvesting attempts this week. Hardware security keys or passkeys block phishing logins even on spoofed domains.',
        priority: 'critical',
        category: 'Account Hardening',
        completed: false
      },
      {
        id: 'REC-2',
        title: 'Block Newly Registered .xyz & .ru Sender Domains',
        description: 'Add mail gateway rules to quarantine inbound emails from unverified .ru and .xyz domains failing DMARC.',
        priority: 'critical',
        category: 'Email Defense',
        completed: false
      },
      {
        id: 'REC-3',
        title: 'Disable Auto-Open for Camera QR Code Links',
        description: 'Always preview decoded QR URIs in SCAM PALADIN before launching them in a mobile browser.',
        priority: 'recommended',
        category: 'Device Hygiene',
        completed: true
      },
      {
        id: 'REC-4',
        title: 'Audit Connected OAuth Apps & Active Sessions',
        description: 'Revoke unused third-party OAuth tokens on primary email and financial accounts.',
        priority: 'recommended',
        category: 'Account Hardening',
        completed: true
      },
      {
        id: 'REC-5',
        title: 'Enable DNS-Level Phishing Protection',
        description: 'Configure encrypted DNS (DoH) with threat-intel filtering on desktop and mobile browsers.',
        priority: 'recommended',
        category: 'Browser & Network',
        completed: true
      },
      {
        id: 'REC-6',
        title: 'Verify Bank Alerts via Official App Only',
        description: 'Never click verification links inside SMS messages; open your banking app directly.',
        priority: 'recommended',
        category: 'Social Engineering',
        completed: true
      }
    ]
  };

  const telemetryData = {
    '7d': [
      { label: 'Mon', safe: 1420, suspicious: 24, malicious: 41 },
      { label: 'Tue', safe: 1680, suspicious: 19, malicious: 38 },
      { label: 'Wed', safe: 1590, suspicious: 31, malicious: 52 },
      { label: 'Thu', safe: 1840, suspicious: 28, malicious: 49 },
      { label: 'Fri', safe: 2110, suspicious: 35, malicious: 64 },
      { label: 'Sat', safe: 1720, suspicious: 22, malicious: 46 },
      { label: 'Sun', safe: 2120, suspicious: 30, malicious: 52 }
    ],
    '30d': [
      { label: 'Wk 1', safe: 8400, suspicious: 140, malicious: 220 },
      { label: 'Wk 2', safe: 9120, suspicious: 165, malicious: 248 },
      { label: 'Wk 3', safe: 8890, suspicious: 152, malicious: 231 },
      { label: 'Wk 4', safe: 10340, suspicious: 189, malicious: 342 }
    ],
    '90d': [
      { label: 'Oct', safe: 31200, suspicious: 520, malicious: 890 },
      { label: 'Nov', safe: 34800, suspicious: 590, malicious: 940 },
      { label: 'Dec', safe: 36750, suspicious: 646, malicious: 1041 }
    ]
  };

  // --------------------------------------------------------------------------
  // Utilities
  // --------------------------------------------------------------------------
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function announce(msg, priority = 'polite') {
    const el = priority === 'assertive' ? $('#sr-live-assertive') : $('#sr-live-polite');
    if (el) {
      el.textContent = '';
      setTimeout(() => { el.textContent = msg; }, 50);
    }
  }

  function verdictBadge(verdict) {
    const map = {
      safe: { cls: 'badge-safe', label: 'SAFE', icon: '✓' },
      suspicious: { cls: 'badge-suspicious', label: 'SUSPICIOUS', icon: '!' },
      malicious: { cls: 'badge-malicious', label: 'MALICIOUS', icon: '✕' }
    };
    const item = map[verdict] || map.safe;
    return `<span class="badge ${item.cls}"><span aria-hidden="true">${item.icon}</span>${item.label}</span>`;
  }

  function scoreColor(score) {
    if (score >= 65) return '#EF4444';
    if (score >= 25) return '#F59E0B';
    return '#00E676';
  }

  function renderGaugeSVG(score) {
    const radius = 44;
    const circumference = Math.PI * radius;
    const offset = circumference - (score / 100) * circumference;
    const color = scoreColor(score);
    return `
      <svg width="132" height="82" viewBox="0 0 120 76" aria-label="Risk score ${score} out of 100">
        <path d="M 16 62 A 44 44 0 0 1 104 62" fill="none" stroke="#1C2840" stroke-width="10" stroke-linecap="round" />
        <path d="M 16 62 A 44 44 0 0 1 104 62" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"
              stroke-dasharray="${circumference}" stroke-dashoffset="${offset}" />
        <text x="60" y="54" text-anchor="middle" fill="#F1F5F9" font-size="22" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">${score}</text>
        <text x="60" y="69" text-anchor="middle" fill="#64748B" font-size="9.5" font-weight="600" font-family="Plus Jakarta Sans, sans-serif">RISK SCORE</text>
      </svg>
    `;
  }

  // --------------------------------------------------------------------------
  // Navigation & Responsive Drawer
  // --------------------------------------------------------------------------
  function navigateTo(route) {
    if (!$(`#view-${route}`)) return;
    state.activeRoute = route;

    $$('.view').forEach(v => v.classList.remove('active'));
    $(`#view-${route}`).classList.add('active');

    $$('.nav-item, .mb-item[data-route]').forEach(btn => {
      const isMatch = btn.dataset.route === route;
      btn.classList.toggle('active', isMatch);
      if (btn.classList.contains('nav-item')) {
        if (isMatch) btn.setAttribute('aria-current', 'page');
        else btn.removeAttribute('aria-current');
      }
    });

    closeMobileSidebar();
    $('#main-content').focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function openMobileSidebar() {
    $('#sidebar').classList.add('open');
    $('#sidebar-backdrop').hidden = false;
  }

  function closeMobileSidebar() {
    $('#sidebar').classList.remove('open');
    $('#sidebar-backdrop').hidden = true;
  }

  // --------------------------------------------------------------------------
  // Dashboard Charts & Tables
  // --------------------------------------------------------------------------
  function renderTelemetryChart() {
    const data = telemetryData[state.activeRange];
    const container = $('#telemetry-chart-container');
    const maxVal = Math.max(...data.map(d => d.safe + d.suspicious + d.malicious));
    const width = 620;
    const height = 210;
    const padLeft = 42;
    const padBottom = 28;
    const plotH = height - padBottom - 14;
    const colW = (width - padLeft - 16) / data.length;
    const barW = Math.min(34, colW * 0.48);

    const gridLines = [0, 0.25, 0.5, 0.75, 1].map(ratio => {
      const y = 14 + plotH * (1 - ratio);
      const val = Math.round(maxVal * ratio);
      const label = val >= 1000 ? `${(val / 1000).toFixed(1)}k` : val;
      return `
        <line x1="${padLeft}" y1="${y}" x2="${width - 10}" y2="${y}" stroke="#1C2840" stroke-dasharray="3 3" />
        <text x="${padLeft - 8}" y="${y + 4}" text-anchor="end" fill="#64748B" font-size="10">${label}</text>
      `;
    }).join('');

    const bars = data.map((d, idx) => {
      const x = padLeft + idx * colW + (colW - barW) / 2;
      const total = d.safe + d.suspicious + d.malicious;
      const safeH = (d.safe / maxVal) * plotH;
      const suspH = Math.max(3, (d.suspicious / maxVal) * plotH);
      const malH = Math.max(4, (d.malicious / maxVal) * plotH);

      const ySafe = 14 + plotH - safeH;
      const ySusp = ySafe - suspH;
      const yMal = ySusp - malH;

      return `
        <g>
          <title>${d.label}: ${d.safe} Safe, ${d.suspicious} Suspicious, ${d.malicious} Malicious (Total ${total})</title>
          <rect x="${x}" y="${ySafe}" width="${barW}" height="${safeH}" rx="2" fill="#00E676" fill-opacity="0.82" />
          <rect x="${x}" y="${ySusp}" width="${barW}" height="${suspH}" rx="1" fill="#F59E0B" />
          <rect x="${x}" y="${yMal}" width="${barW}" height="${malH}" rx="2" fill="#EF4444" />
          <text x="${x + barW / 2}" y="${height - 8}" text-anchor="middle" fill="#94A3B8" font-size="11">${d.label}</text>
        </g>
      `;
    }).join('');

    container.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" width="100%" height="215" style="overflow:visible">
        ${gridLines}
        ${bars}
      </svg>
    `;
  }

  function renderChannelDonut() {
    const channels = [
      { name: 'URL Phishing', pct: 44, color: '#EF4444' },
      { name: 'Email Spoofing', pct: 28, color: '#F59E0B' },
      { name: 'SMS / Messaging', pct: 19, color: '#38BDF8' },
      { name: 'QR Quishing', pct: 9, color: '#00E676' }
    ];
    const r = 52;
    const c = 2 * Math.PI * r;
    let offset = 0;

    const segments = channels.map(ch => {
      const dash = (ch.pct / 100) * c;
      const seg = `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${ch.color}" stroke-width="14"
        stroke-dasharray="${dash} ${c - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 70 70)" />`;
      offset += dash;
      return seg;
    }).join('');

    $('#channel-donut-container').innerHTML = `
      <svg width="144" height="144" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r="${r}" fill="none" stroke="#1C2840" stroke-width="14" />
        ${segments}
        <text x="70" y="67" text-anchor="middle" fill="#F1F5F9" font-size="18" font-weight="700">531</text>
        <text x="70" y="83" text-anchor="middle" fill="#64748B" font-size="10">FLAGGED</text>
      </svg>
    `;

    $('#channel-donut-legend').innerHTML = channels.map(ch => `
      <div class="donut-legend-row">
        <span class="legend-item"><i class="dot" style="background:${ch.color}"></i>${ch.name}</span>
        <strong class="mono">${ch.pct}%</strong>
      </div>
    `).join('');
  }

  function renderDashboardRecent() {
    const rows = state.history.slice(0, 5);
    $('#dashboard-recent-tbody').innerHTML = rows.map(item => `
      <tr data-scan-id="${item.id}" style="cursor:pointer">
        <td class="payload-cell" title="${escapeHtml(item.payload)}">${escapeHtml(item.payload)}</td>
        <td><span class="badge badge-info">${escapeHtml(item.channel)}</span></td>
        <td class="mono" style="color:${scoreColor(item.score)};font-weight:700">${item.score}/100</td>
        <td>${verdictBadge(item.verdict)}</td>
        <td>${escapeHtml(item.timestamp)}</td>
      </tr>
    `).join('');
  }

  // --------------------------------------------------------------------------
  // Heuristic AI Analysis Engine (Client-side Demo)
  // --------------------------------------------------------------------------
  function analyzeURL(url) {
    const lower = url.toLowerCase();
    const suspiciousTLDs = ['.xyz', '.ru', '.cc', '.top', '.tk', 'bit.ly', 'tinyurl'];
    const spoofKeywords = ['paypa1', 'micr0soft', 'verify', 'urgent', 'login', 'secure-bank', 'update', 'ticket'];
    const hits = [];
    let score = 8;

    suspiciousTLDs.forEach(t => { if (lower.includes(t)) { score += 34; hits.push(`High-Risk TLD / Shortener (${t})`); } });
    spoofKeywords.forEach(k => { if (lower.includes(k)) { score += 22; hits.push(`Phishing Keyword (${k})`); } });
    if (lower.startsWith('http://')) { score += 18; hits.push('Unencrypted HTTP Protocol'); }
    if (score < 20) hits.push('Valid TLS & Established Domain');

    score = Math.min(98, score);
    const verdict = score >= 65 ? 'malicious' : score >= 25 ? 'suspicious' : 'safe';
    return {
      payload: url,
      channel: 'URL',
      score,
      verdict,
      summary: verdict === 'malicious'
        ? 'High-confidence phishing or credential-harvesting URL detected. Do not enter credentials or download files.'
        : verdict === 'suspicious'
        ? 'Unusual URL characteristics detected (shortener or unverified TLD). Verify destination before proceeding.'
        : 'No phishing indicators, typosquatting, or malicious redirects detected for this URL.',
      indicators: hits,
      meta: {
        'Protocol': lower.startsWith('https://') ? 'HTTPS (TLS 1.3)' : 'HTTP (Unencrypted)',
        'Redirect Hops': verdict === 'malicious' ? '2 redirects' : '0 redirects',
        'Domain Reputation': verdict === 'safe' ? 'Trusted' : 'Low / Unverified',
        'Blacklist Match': verdict === 'malicious' ? '3 Threat Feeds' : '0 Feeds'
      }
    };
  }

  function analyzeMessage(text) {
    const lower = text.toLowerCase();
    const dangerWords = ['urgent', 'suspended', 'verify', 'gift card', 'zelle', '2 hours', 'lose access', 'http://', 'https://'];
    const hits = [];
    let score = 6;

    dangerWords.forEach(w => {
      if (lower.includes(w)) {
        score += 22;
        hits.push(`Trigger: "${w}"`);
      }
    });
    if (hits.length === 0) hits.push('No Social Engineering Patterns');

    score = Math.min(96, score);
    const verdict = score >= 65 ? 'malicious' : score >= 25 ? 'suspicious' : 'safe';
    const urlMatch = text.match(/https?:\/\/[^\s]+/i);

    return {
      payload: text,
      channel: 'Message',
      score,
      verdict,
      extractedUrl: urlMatch ? urlMatch[0] : null,
      summary: verdict === 'malicious'
        ? 'Social engineering and urgency manipulation detected. Common smishing / impersonation pattern.'
        : verdict === 'suspicious'
        ? 'Contains mild urgency or payment cues. Confirm sender identity out-of-band.'
        : 'Message appears benign with no coercive language or malicious links.',
      indicators: hits,
      meta: {
        'Intent Classification': verdict === 'safe' ? 'Informational' : 'Credential / Payment Lure',
        'Embedded URL': urlMatch ? urlMatch[0] : 'None',
        'AI Confidence': '96.4%'
      }
    };
  }

  function analyzeEmail(sender, subject, body) {
    const combined = `${sender} ${subject} ${body}`.toLowerCase();
    const hits = [];
    let score = 7;

    if (combined.includes('micr0soft') || combined.includes('.ru') || combined.includes('.xyz')) {
      score += 48;
      hits.push('Homoglyph / Spoofed Sender Domain');
    }
    if (combined.includes('action required') || combined.includes('unusual sign-in') || combined.includes('verify')) {
      score += 28;
      hits.push('Account Suspension Pretext');
    }
    if (combined.includes('http://') || combined.includes('https://')) {
      score += 12;
    }
    if (hits.length === 0) hits.push('SPF/DKIM/DMARC Aligned');

    score = Math.min(97, score);
    const verdict = score >= 65 ? 'malicious' : score >= 25 ? 'suspicious' : 'safe';
    const urlMatch = body.match(/https?:\/\/[^\s]+/i);

    return {
      payload: `${sender} — ${subject}`,
      channel: 'Email',
      score,
      verdict,
      extractedUrl: urlMatch ? urlMatch[0] : null,
      summary: verdict === 'malicious'
        ? 'Sender domain spoofing and failed email authentication detected. Likely phishing campaign.'
        : verdict === 'suspicious'
        ? 'Unverified sender alignment. Inspect links carefully before interacting.'
        : 'Sender authentication (SPF, DKIM, DMARC) passed with no phishing heuristics.',
      indicators: hits,
      meta: {
        'SPF': verdict === 'safe' ? 'PASS' : 'FAIL',
        'DKIM': verdict === 'safe' ? 'PASS' : 'NONE',
        'DMARC': verdict === 'safe' ? 'PASS' : 'FAIL',
        'Extracted Link': urlMatch ? urlMatch[0] : 'None'
      }
    };
  }

  function runScanWorkflow(progressEl, resultEl, analyzerFn) {
    resultEl.hidden = true;
    progressEl.hidden = false;
    announce('Starting AI threat analysis...');

    progressEl.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between">
        <strong>Running Paladin AI Pipeline...</strong>
        <span class="mono text-accent">v2.4</span>
      </div>
      <div class="scan-steps">
        <div class="scan-step done">1. Extracting Artifacts</div>
        <div class="scan-step" id="step-2">2. Threat Intel Lookup</div>
        <div class="scan-step" id="step-3">3. AI Heuristics</div>
        <div class="scan-step" id="step-4">4. Computing Verdict</div>
      </div>
    `;

    setTimeout(() => { const s2 = $('#step-2', progressEl); if (s2) s2.classList.add('done'); }, 220);
    setTimeout(() => { const s3 = $('#step-3', progressEl); if (s3) s3.classList.add('done'); }, 450);

    setTimeout(() => {
      progressEl.hidden = true;
      const res = analyzerFn();
      const record = {
        id: `SCN-${Math.floor(9043 + Math.random() * 900)}`,
        timestamp: 'Just now',
        ...res
      };
      state.history.unshift(record);
      $('#history-count-badge').textContent = state.history.length;
      renderDashboardRecent();
      renderHistoryTable();

      renderVerdictCard(resultEl, record);
      resultEl.hidden = false;
      announce(
        `Scan complete. Verdict: ${record.verdict.toUpperCase()}, risk score ${record.score} out of 100.`,
        record.verdict === 'malicious' ? 'assertive' : 'polite'
      );
    }, 700);
  }

  function renderVerdictCard(container, record) {
    const metaTiles = Object.entries(record.meta || {}).map(([k, v]) => `
      <div class="intel-tile">
        <div class="intel-tile-label">${escapeHtml(k)}</div>
        <div class="intel-tile-val mono">${escapeHtml(v)}</div>
      </div>
    `).join('');

    const indicators = (record.indicators || []).map(ind =>
      `<span class="indicator-tag">${escapeHtml(ind)}</span>`
    ).join('');

    let transcriptHtml = '';
    if (record.channel === 'Message') {
      let highlighted = escapeHtml(record.payload);
      const flags = ['URGENT', 'suspended', 'verify', '2 hours', 'lose access', 'gift card', 'Zelle'];
      flags.forEach(word => {
        const re = new RegExp(`(${word})`, 'gi');
        highlighted = highlighted.replace(re, `<mark class="flag-${record.verdict === 'malicious' ? 'danger' : 'warning'}">$1</mark>`);
      });
      transcriptHtml = `<div class="highlighted-transcript">${highlighted}</div>`;
    }

    const handoffBtn = record.extractedUrl
      ? `<button type="button" class="btn btn-secondary btn-sm handoff-url-btn" data-url="${escapeHtml(record.extractedUrl)}">Inspect Extracted URL →</button>`
      : '';

    const recBtn = record.verdict !== 'safe'
      ? `<button type="button" class="btn btn-primary btn-sm" data-route="recommendations">View Security Recommendations</button>`
      : '';

    container.innerHTML = `
      <article class="verdict-card ${record.verdict}">
        <div class="verdict-top">
          <div class="verdict-summary">
            ${verdictBadge(record.verdict)}
            <h2>${record.verdict === 'malicious' ? 'High-Risk Threat Detected' : record.verdict === 'suspicious' ? 'Suspicious Indicators Found' : 'No Threats Detected'}</h2>
            <p>${escapeHtml(record.summary)}</p>
          </div>
          <div>${renderGaugeSVG(record.score)}</div>
        </div>
        ${transcriptHtml}
        <div class="verdict-details-grid">${metaTiles}</div>
        <div class="indicators-list">${indicators}</div>
        <div class="verdict-actions">
          ${recBtn}
          ${handoffBtn}
          <button type="button" class="btn btn-ghost btn-sm" data-route="scan-history">View in Audit Log</button>
        </div>
      </article>
    `;
  }

  // --------------------------------------------------------------------------
  // Scan History & Detail Drawer
  // --------------------------------------------------------------------------
  function renderHistoryTable() {
    const query = ($('#history-search')?.value || '').toLowerCase();
    const typeFilter = $('#history-type-filter')?.value || 'all';
    const riskFilter = $('#history-risk-filter')?.value || 'all';

    const filtered = state.history.filter(item => {
      const matchQuery = item.payload.toLowerCase().includes(query) || item.id.toLowerCase().includes(query);
      const matchType = typeFilter === 'all' || item.channel === typeFilter;
      const matchRisk = riskFilter === 'all' || item.verdict === riskFilter;
      return matchQuery && matchType && matchRisk;
    });

    const tbody = $('#history-tbody');
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:32px;color:var(--text-muted)">No scan records match your filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map(item => `
      <tr>
        <td class="payload-cell" title="${escapeHtml(item.payload)}">${escapeHtml(item.payload)}</td>
        <td><span class="badge badge-info">${escapeHtml(item.channel)}</span></td>
        <td class="mono" style="color:${scoreColor(item.score)};font-weight:700">${item.score}/100</td>
        <td>${verdictBadge(item.verdict)}</td>
        <td>${escapeHtml(item.timestamp)}</td>
        <td><button class="btn btn-ghost btn-sm view-detail-btn" data-scan-id="${item.id}">Inspect</button></td>
      </tr>
    `).join('');
  }

  function openDetailDrawer(scanId) {
    const record = state.history.find(h => h.id === scanId);
    if (!record) return;
    $('#drawer-title').textContent = `Report · ${record.id}`;
    const body = $('#drawer-body');
    body.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">
        ${verdictBadge(record.verdict)}
        <span class="mono" style="color:var(--text-muted)">${escapeHtml(record.timestamp)}</span>
      </div>
      <div style="text-align:center;margin-bottom:16px">${renderGaugeSVG(record.score)}</div>
      <div class="intel-tile" style="margin-bottom:14px">
        <div class="intel-tile-label">Analyzed Payload (${escapeHtml(record.channel)})</div>
        <div class="intel-tile-val mono">${escapeHtml(record.payload)}</div>
      </div>
      <p style="color:var(--text-secondary);margin-bottom:16px">${escapeHtml(record.summary)}</p>
      <div class="verdict-details-grid" style="grid-template-columns:1fr 1fr">
        ${Object.entries(record.meta || {}).map(([k, v]) => `
          <div class="intel-tile">
            <div class="intel-tile-label">${escapeHtml(k)}</div>
            <div class="intel-tile-val mono">${escapeHtml(v)}</div>
          </div>
        `).join('')}
      </div>
      <div class="indicators-list" style="margin-top:16px">
        ${(record.indicators || []).map(i => `<span class="indicator-tag">${escapeHtml(i)}</span>`).join('')}
      </div>
    `;
    $('#detail-drawer-backdrop').hidden = false;
    $('#drawer-close-btn').focus();
  }

  function closeDetailDrawer() {
    $('#detail-drawer-backdrop').hidden = true;
  }

  function exportHistoryCSV() {
    const headers = ['ID', 'Channel', 'Score', 'Verdict', 'Timestamp', 'Payload'];
    const rows = state.history.map(h => [
      h.id, h.channel, h.score, h.verdict, h.timestamp, `"${h.payload.replace(/"/g, '""')}"`
    ]);
    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'scam-paladin-audit-log.csv';
    a.click();
    URL.revokeObjectURL(url);
  }

  // --------------------------------------------------------------------------
  // Security Recommendations
  // --------------------------------------------------------------------------
  function renderRecommendations() {
    const total = state.recommendations.length;
    const completedCount = state.recommendations.filter(r => r.completed).length;
    const pct = Math.round((completedCount / total) * 100);

    $('#recs-posture-score').textContent = `${pct}%`;
    $('#recs-progress-fill').style.width = `${pct}%`;
    $('#recs-progress-bar').setAttribute('aria-valuenow', pct);
    $('#recs-counts').textContent = `${completedCount} of ${total} completed`;
    $('#kpi-protection-score').innerHTML = `${Math.max(65, pct)}<span class="kpi-unit">/100</span>`;

    const list = state.recommendations.filter(r => {
      if (state.recFilter === 'completed') return r.completed;
      if (state.recFilter === 'critical') return !r.completed && r.priority === 'critical';
      if (state.recFilter === 'recommended') return !r.completed && r.priority === 'recommended';
      return true;
    });

    $('#recs-grid').innerHTML = list.map(rec => `
      <article class="card rec-card ${rec.completed ? 'completed' : ''}">
        <div>
          <span class="badge ${rec.completed ? 'badge-safe' : rec.priority === 'critical' ? 'badge-malicious' : 'badge-suspicious'}">
            ${rec.completed ? 'Completed' : rec.priority}
          </span>
          <h3>${escapeHtml(rec.title)}</h3>
          <p>${escapeHtml(rec.description)}</p>
        </div>
        <div class="rec-footer">
          <span style="font-size:12px;color:var(--text-muted)">${escapeHtml(rec.category)}</span>
          <button class="btn ${rec.completed ? 'btn-ghost' : 'btn-secondary'} btn-sm toggle-rec-btn" data-rec-id="${rec.id}">
            ${rec.completed ? 'Reopen' : 'Mark Resolved'}
          </button>
        </div>
      </article>
    `).join('');
  }

  // --------------------------------------------------------------------------
  // Command Palette (Ctrl + K)
  // --------------------------------------------------------------------------
  const commandRoutes = [
    { label: 'Go to Dashboard', route: 'dashboard', tag: 'View' },
    { label: 'Open URL Scanner', route: 'url-scanner', tag: 'Scanner' },
    { label: 'Open Message Scanner', route: 'message-scanner', tag: 'Scanner' },
    { label: 'Open Email Phishing Scanner', route: 'email-scanner', tag: 'Scanner' },
    { label: 'Open QR Code Scanner', route: 'qr-scanner', tag: 'Scanner' },
    { label: 'View Scan History', route: 'scan-history', tag: 'Logs' },
    { label: 'View Security Recommendations', route: 'recommendations', tag: 'Hardening' }
  ];

  function openCommandModal() {
    $('#command-modal-backdrop').hidden = false;
    $('#command-input').value = '';
    renderCommandResults('');
    $('#command-input').focus();
  }

  function closeCommandModal() {
    $('#command-modal-backdrop').hidden = true;
  }

  function renderCommandResults(q) {
    const query = q.toLowerCase();
    const matched = commandRoutes.filter(r => r.label.toLowerCase().includes(query));
    $('#command-results').innerHTML = matched.map(item => `
      <button class="command-item" data-cmd-route="${item.route}">
        <span>${escapeHtml(item.label)}</span>
        <span class="badge badge-info">${item.tag}</span>
      </button>
    `).join('') || `<div style="padding:16px;color:var(--text-muted);text-align:center">No matching commands</div>`;
  }

  // --------------------------------------------------------------------------
  // Real Backend Integration: URL Scanner
  // --------------------------------------------------------------------------
  const API_BASE_URL = 'http://127.0.0.1:5000';

  async function submitUrlToBackend(url) {
    const progressEl = $('#url-scan-progress');
    const resultEl = $('#url-scan-result');
    const submitBtn = $('#url-scan-form button[type="submit"]');

    resultEl.hidden = true;
    progressEl.hidden = false;
    if (submitBtn) submitBtn.disabled = true;
    announce('Submitting URL to SCAM PALADIN backend...');

    progressEl.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between">
        <strong>Validating URL with Backend API...</strong>
        <span class="mono text-accent">POST /api/scan/url</span>
      </div>
    `;

    try {
      const response = await fetch(`${API_BASE_URL}/api/scan/url`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ url })
      });

      let data;
      try {
        data = await response.json();
      } catch {
        throw new Error('Invalid JSON response received from the server.');
      }

      if (!response.ok) {
        const errMsg = data?.message || `Server returned HTTP ${response.status}`;
        renderUrlError(resultEl, errMsg, response.status);
        announce(`URL validation failed: ${errMsg}`, 'assertive');
        return;
      }

      if (!data || typeof data.success !== 'boolean' || !data.submitted_url) {
        throw new Error('Unexpected response format from the server.');
      }

      renderUrlValidationSuccess(resultEl, data);
      announce(`URL received by backend: ${data.submitted_url}`);
    } catch (err) {
      const isNetworkError = err instanceof TypeError;
      const message = isNetworkError
        ? 'Unable to connect to the SCAM PALADIN backend at http://127.0.0.1:5000. Ensure the Flask server is running.'
        : err.message || 'An unexpected error occurred.';
      renderUrlError(resultEl, message);
      announce(`Error: ${message}`, 'assertive');
    } finally {
      progressEl.hidden = true;
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  function renderUrlValidationSuccess(container, data) {
    container.innerHTML = `
      <article class="verdict-card">
        <div class="verdict-top">
          <div class="verdict-summary">
            <span class="badge badge-info">VALIDATED · PENDING ANALYSIS</span>
            <h2>${escapeHtml(data.message)}</h2>
            <p>The backend validated the URL format. Threat scoring and AI scam detection are not yet enabled.</p>
          </div>
        </div>
        <div class="verdict-details-grid">
          <div class="intel-tile">
            <div class="intel-tile-label">Submitted URL</div>
            <div class="intel-tile-val mono">${escapeHtml(data.submitted_url)}</div>
          </div>
          <div class="intel-tile">
            <div class="intel-tile-label">Backend Status</div>
            <div class="intel-tile-val mono">HTTP 200 OK (success: true)</div>
          </div>
        </div>
      </article>
    `;
    container.hidden = false;
  }

  function renderUrlError(container, message, statusCode = null) {
    const label = statusCode ? `HTTP ${statusCode} ERROR` : 'CONNECTION ERROR';
    container.innerHTML = `
      <article class="verdict-card malicious">
        <div class="verdict-top">
          <div class="verdict-summary">
            <span class="badge badge-malicious">${escapeHtml(label)}</span>
            <h2>URL Submission Failed</h2>
            <p>${escapeHtml(message)}</p>
          </div>
        </div>
      </article>
    `;
    container.hidden = false;
  }

  // --------------------------------------------------------------------------
  // Event Wiring
  // --------------------------------------------------------------------------
  function initEvents() {
    // Route navigation clicks
    document.addEventListener('click', e => {
      const routeBtn = e.target.closest('[data-route]');
      if (routeBtn) {
        e.preventDefault();
        navigateTo(routeBtn.dataset.route);
        return;
      }

      const handoff = e.target.closest('.handoff-url-btn');
      if (handoff) {
        $('#url-input').value = handoff.dataset.url;
        navigateTo('url-scanner');
        return;
      }

      const detailBtn = e.target.closest('[data-scan-id]');
      if (detailBtn) {
        openDetailDrawer(detailBtn.dataset.scanId);
        return;
      }

      const recToggle = e.target.closest('.toggle-rec-btn');
      if (recToggle) {
        const rec = state.recommendations.find(r => r.id === recToggle.dataset.recId);
        if (rec) {
          rec.completed = !rec.completed;
          renderRecommendations();
        }
      }
    });

    // Mobile sidebar & drawer
    $('#mobile-menu-btn').addEventListener('click', openMobileSidebar);
    $('#mobile-more-btn').addEventListener('click', openMobileSidebar);
    $('#sidebar-close-btn').addEventListener('click', closeMobileSidebar);
    $('#sidebar-backdrop').addEventListener('click', closeMobileSidebar);
    $('#topbar-quick-scan-btn').addEventListener('click', () => navigateTo('url-scanner'));

    // Timeframe segmented buttons
    $$('.seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        $$('.seg-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        state.activeRange = btn.dataset.range;
        renderTelemetryChart();
      });
    });

    // URL Scanner (Connected to Flask Backend)
    $('#url-scan-form').addEventListener('submit', async e => {
      e.preventDefault();
      const val = $('#url-input').value.trim();
      if (!val) return;
      await submitUrlToBackend(val);
    });
    $$('[data-sample-url]').forEach(btn => {
      btn.addEventListener('click', () => { $('#url-input').value = btn.dataset.sampleUrl; });
    });

    // Message Scanner
    $('#message-scan-form').addEventListener('submit', e => {
      e.preventDefault();
      const val = $('#message-input').value.trim();
      if (!val) return;
      runScanWorkflow($('#message-scan-progress'), $('#message-scan-result'), () => analyzeMessage(val));
    });
    $$('[data-sample-msg]').forEach(btn => {
      btn.addEventListener('click', () => { $('#message-input').value = btn.dataset.sampleMsg; });
    });

    // Email Scanner
    $('#email-scan-form').addEventListener('submit', e => {
      e.preventDefault();
      const sender = $('#email-sender').value.trim();
      const subject = $('#email-subject').value.trim();
      const body = $('#email-body').value.trim();
      if (!sender || !subject || !body) return;
      runScanWorkflow($('#email-scan-progress'), $('#email-scan-result'), () => analyzeEmail(sender, subject, body));
    });
    $$('[data-sample-email]').forEach(btn => {
      btn.addEventListener('click', () => {
        if (btn.dataset.sampleEmail === 'spoof') {
          $('#email-sender').value = 'Microsoft Security <alert@micr0soft-support.ru>';
          $('#email-subject').value = 'Action Required: Unusual Sign-in Activity';
          $('#email-body').value = 'We detected an unauthorized login. Verify your account immediately at https://micr0soft-support.ru/auth to avoid suspension.';
        } else {
          $('#email-sender').value = 'GitHub <noreply@github.com>';
          $('#email-subject').value = 'Your security advisory digest';
          $('#email-body').value = 'Here is your weekly Dependabot summary on https://github.com/security.';
        }
      });
    });

    // QR Code Scanner
    const dropzone = $('#qr-dropzone');
    const fileInput = $('#qr-file-input');
    dropzone.addEventListener('click', () => fileInput.click());
    dropzone.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } });
    dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', e => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      if (e.dataTransfer.files.length) simulateQRFileDecode(e.dataTransfer.files[0].name);
    });
    fileInput.addEventListener('change', () => {
      if (fileInput.files.length) simulateQRFileDecode(fileInput.files[0].name);
    });

    function simulateQRFileDecode(filename) {
      const payload = filename.toLowerCase().includes('safe')
        ? 'https://docs.python.org/3/'
        : 'https://parking-fine-pay.cc/ticket/8812';
      $('#qr-manual-input').value = payload;
      inspectQRPayload(payload);
    }

    function inspectQRPayload(payload) {
      $('#qr-empty-state').hidden = true;
      runScanWorkflow($('#qr-scan-progress'), $('#qr-scan-result'), () => {
        const res = analyzeURL(payload);
        return { ...res, channel: 'QR', extractedUrl: payload };
      });
    }

    $('#qr-analyze-btn').addEventListener('click', () => {
      const val = $('#qr-manual-input').value.trim();
      if (val) inspectQRPayload(val);
    });
    $$('[data-sample-qr]').forEach(btn => {
      btn.addEventListener('click', () => {
        $('#qr-manual-input').value = btn.dataset.sampleQr;
        inspectQRPayload(btn.dataset.sampleQr);
      });
    });

    // History Filters & Export
    $('#history-search').addEventListener('input', renderHistoryTable);
    $('#history-type-filter').addEventListener('change', renderHistoryTable);
    $('#history-risk-filter').addEventListener('change', renderHistoryTable);
    $('#export-history-btn').addEventListener('click', exportHistoryCSV);

    // Recommendations Filters
    $$('[data-rec-filter]').forEach(btn => {
      btn.addEventListener('click', () => {
        $$('[data-rec-filter]').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        state.recFilter = btn.dataset.recFilter;
        renderRecommendations();
      });
    });

    // Drawer & Command Palette
    $('#drawer-close-btn').addEventListener('click', closeDetailDrawer);
    $('#detail-drawer-backdrop').addEventListener('click', e => {
      if (e.target.id === 'detail-drawer-backdrop') closeDetailDrawer();
    });

    $('#command-search-trigger').addEventListener('click', openCommandModal);
    $('#command-modal-backdrop').addEventListener('click', e => {
      if (e.target.id === 'command-modal-backdrop') closeCommandModal();
    });
    $('#command-input').addEventListener('input', e => renderCommandResults(e.target.value));
    $('#command-results').addEventListener('click', e => {
      const btn = e.target.closest('[data-cmd-route]');
      if (btn) {
        closeCommandModal();