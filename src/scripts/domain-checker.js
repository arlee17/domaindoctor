const form = document.querySelector('#domain-form');
const input = document.querySelector('#domain-input');
const submitButton = form.querySelector('button[type="submit"]');
const themeToggle = document.querySelector('#theme-toggle');
const error = document.querySelector('#domain-error');
const clearHistoryButton = document.querySelector('#clear-history');
const historyList = document.querySelector('#history-list');
const emptyState = document.querySelector('#empty-state');
const reportView = document.querySelector('#report');
const summaryRail = document.querySelector('#summary-rail');
const reportNav = document.querySelector('#report-nav');

const loadingOverlay = document.querySelector('#loading-overlay');
const loadingStep    = document.querySelector('#loading-step');
const progressBar    = document.querySelector('#progress-bar');

function setProgress(pct, label) {
  progressBar.style.width = `${pct}%`;
  loadingStep.textContent = label;
}

function showLoading() {
  loadingOverlay.classList.remove('hidden');
  setProgress(0, 'Initializing…');
}

function hideLoading() {
  loadingOverlay.classList.add('hidden');
  progressBar.style.width = '0%';
}

const storageKey = 'domaindoctor:domains';
const themeKey = 'domaindoctor:theme';
const qs = (selector) => document.querySelector(selector);
const sunIcon = `
  <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <circle cx="12" cy="12" r="4"></circle>
    <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"></path>
  </svg>`;
const moonIcon = `
  <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M20.99 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 20.99 12.79Z"></path>
  </svg>`;

function normalizeDomain(value) {
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .split('/')[0]
    .split('?')[0];
}

function isValidDomain(domain) {
  return /^(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/.test(domain);
}

function scoreClass(score) {
  if (score == null || Number.isNaN(score)) return 'status-info';
  if (score >= 90) return 'status-good';
  if (score >= 50) return 'status-warn';
  return 'status-bad';
}

function setTheme(theme) {
  document.documentElement.classList.toggle('dark', theme === 'dark');
  try { localStorage.setItem(themeKey, theme); } catch {}
  themeToggle.classList.add('icon-button');
  themeToggle.innerHTML = theme === 'dark' ? sunIcon : moonIcon;
}

function initTheme() {
  let saved;
  try { saved = localStorage.getItem(themeKey); } catch {}
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  setTheme(saved || (prefersDark ? 'dark' : 'light'));
}

function getHistory() {
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey) || '[]');
    return Array.isArray(saved) ? saved.filter((domain) => typeof domain === 'string' && isValidDomain(domain)) : [];
  } catch {
    return [];
  }
}

function saveDomain(domain) {
  const next = [domain, ...getHistory().filter((item) => item !== domain)].slice(0, 8);
  try { localStorage.setItem(storageKey, JSON.stringify(next)); } catch {}
  renderHistory();
}

function renderHistory() {
  const items = getHistory();
  historyList.innerHTML = items.length
    ? items
        .map(
          (domain) =>
            `<button class="rounded-full border border-line bg-field px-3 py-1 text-xs font-bold text-muted transition hover:bg-[color:var(--accent-dim)] hover:border-[color:var(--accent-border)] hover:text-[color:var(--accent-text)]" type="button" data-domain="${domain}">${domain}</button>`
        )
        .join('')
    : '<p class="text-xs text-muted">No saved targets</p>';
}

function pairGrid(data) {
  return Object.entries(data)
    .map(
      ([label, value]) => `
        <div class="data-card">
          <dt class="label">${label}</dt>
          <dd class="value">${value}</dd>
        </div>
      `
    )
    .join('');
}

function formatStrategyScore(score) {
  return typeof score === 'number' && !Number.isNaN(score) ? score : 'N/A';
}

function renderScoreCard(label, strategy, score) {
  const hasScore = typeof score === 'number' && !Number.isNaN(score);
  const displayScore = hasScore ? score : 'N/A';
  const width = hasScore ? score : 0;
  return `
    <article class="metric-card">
      <div class="flex items-center justify-between gap-3">
        <div class="min-w-0">
          <h3 class="text-xs font-black uppercase text-ink">${label}</h3>
          <p class="mt-1 text-[10px] font-black uppercase text-muted">${strategy}</p>
        </div>
        <span class="status-pill ${scoreClass(score)}">${hasScore ? 'Lighthouse' : 'Unavailable'}</span>
      </div>
      <div class="mt-3 flex items-end justify-between gap-3">
        <p class="text-4xl font-black text-ink">${displayScore}</p>
        <p class="pb-1 text-[10px] font-black uppercase text-muted">score</p>
      </div>
      <div class="mt-3 h-1.5 overflow-hidden rounded-full" style="background:var(--line)">
        <div class="h-full rounded-full transition-all" style="width:${width}%;background:var(--accent)"></div>
      </div>
    </article>
  `;
}

function renderReport(report) {
  const raw = JSON.stringify(report, null, 2);
  const data = JSON.parse(JSON.stringify(report, (_, value) => typeof value === 'string'
    ? value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
    : value));

  qs('#report-domain').textContent = data.domain;
  qs('#overall-score').textContent = data.overall == null ? 'N/A' : String(data.overall);
  qs('.score-ring').style.setProperty('--score', data.overall == null ? 0 : data.overall);
  qs('#overall-status').className = `status-pill ${scoreClass(data.overall)}`;
  qs('#overall-status').textContent = data.overall == null ? 'Unavailable' : `Lighthouse mean · ${data.primaryScoreStrategy}`;

  qs('#overview-list').innerHTML = pairGrid({
    Generated: new Date(data.generatedAt).toLocaleString('en-US'),
    Reg: data.registrar,
    'Registered IP network': data.networkInfo['Registered network name'],
    'Final HTTP status': data.crawler['Final response status']
  });

  qs('#score-cards').innerHTML = [
    renderScoreCard('Performance', 'Mobile', data.scoresByStrategy?.mobile?.performance),
    renderScoreCard('Performance', 'Desktop', data.scoresByStrategy?.desktop?.performance),
    renderScoreCard('Accessibility', 'Mobile', data.scoresByStrategy?.mobile?.accessibility),
    renderScoreCard('Accessibility', 'Desktop', data.scoresByStrategy?.desktop?.accessibility),
    renderScoreCard('Best practices', 'Mobile', data.scoresByStrategy?.mobile?.bestPractices),
    renderScoreCard('Best practices', 'Desktop', data.scoresByStrategy?.desktop?.bestPractices),
    renderScoreCard('SEO', 'Mobile', data.scoresByStrategy?.mobile?.seo),
    renderScoreCard('SEO', 'Desktop', data.scoresByStrategy?.desktop?.seo)
  ].join('');

  qs('#risk-count').className = `status-pill ${data.risks.length ? 'status-warn' : 'status-good'}`;
  qs('#risk-count').textContent = data.risks.length ? `${data.risks.length} notes` : 'No notes';
  qs('#risk-list').innerHTML = data.risks.length
    ? data.risks
        .map(
          (risk) => `
            <article class="data-card">
              <div class="flex items-center justify-between gap-3">
                <h4 class="text-xs font-black text-ink">${risk.title}</h4>
                <span class="status-pill ${risk.level === 'High' ? 'status-bad' : risk.level === 'Medium' ? 'status-warn' : 'status-good'}">${risk.level}</span>
              </div>
              <p class="mt-2 text-xs leading-5 text-muted">${risk.detail}</p>
            </article>
          `
        )
        .join('')
    : '<p class="rounded-md border border-line bg-field p-3 text-xs font-bold text-ink">No notes from the checks shown.</p>';

  qs('#whois-grid').innerHTML = pairGrid(data.whois);
  qs('#ssl-grid').innerHTML = pairGrid(data.ssl);
  const dnsUnavailable = data.dnsUnavailable || [];
  const dnsCounts = Object.values(data.dns).map((records) => records?.length ?? 0);
  const maxDnsCount = Math.max(1, ...dnsCounts);
  qs('#dns-count').textContent = dnsUnavailable.length === dnsCounts.length
    ? 'Unavailable'
    : `${dnsCounts.reduce((total, count) => total + count, 0)} records returned`;

  qs('#dns-records').innerHTML = Object.entries(data.dns)
    .map(([type, answer]) => {
      const available = !dnsUnavailable.includes(type);
      const records = answer ?? [];
      const values = records.length ? records : [available ? 'No records returned' : 'Unavailable'];
      return `
        <div class="record-row">
          <div>
            <span class="status-pill ${records.length ? 'status-good' : 'status-info'}">${type}${available ? ` · ${records.length}` : ''}</span>
            ${available ? `<div class="mt-1 h-1.5 overflow-hidden rounded-full" style="background:var(--line)"><div class="h-full rounded-full" style="width:${records.length / maxDnsCount * 100}%;background:var(--accent)"></div></div>` : ''}
          </div>
          <div class="grid gap-1">
            ${values.map((record) => `<p class="code-line">${record}</p>`).join('')}
          </div>
        </div>
      `;
    })
    .join('');

  qs('#subdomain-count').textContent = `${data.subdomains.length} hosts`;
  qs('#subdomain-list').innerHTML = data.subdomains.length
    ? data.subdomains
        .map(
          (item) => `
            <article class="grid gap-2 border-b border-line p-3 sm:grid-cols-[1fr_76px]">
              <div class="min-w-0">
                <p class="break-words text-xs font-black text-ink">${item.host}</p>
                <div class="mt-1 grid gap-1">
                  ${item.records.map((record) => `<p class="code-line">${record}</p>`).join('')}
                </div>
              </div>
              <span class="status-pill status-info self-start justify-self-start sm:justify-self-end">${item.types.join(', ')}</span>
            </article>
          `
        )
        .join('')
    : '<p class="p-3 text-xs font-bold text-muted">The lookup returned no common subdomains.</p>';

  qs('#dns-health-grid').innerHTML = Object.entries(data.dnsHealth)
    .map(
      ([label, value]) => `
        <article class="data-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  qs('#ip-inventory').innerHTML = data.ipInventory.length
    ? data.ipInventory
        .map((ip) => `<p class="code-line">${ip}</p>`)
        .join('')
    : '<p class="text-xs font-bold text-muted">No public IP records were collected.</p>';

  qs('#endpoint-grid').innerHTML = data.endpointSurface
    .map(
      (endpoint) => `
        <article class="data-card">
          <div class="flex items-start justify-between gap-2">
            <p class="text-xs font-black text-ink">${endpoint.label}</p>
            <span class="status-pill ${endpoint.status === 'No HTTP response' ? 'status-warn' : 'status-info'}">${endpoint.status}</span>
          </div>
          <p class="code-line mt-2">${endpoint.url}</p>
        </article>
      `
    )
    .join('');

  qs('#headers-list').innerHTML = data.headers
    .map(
      ([name, ok, value]) => `
        <article class="data-card">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h4 class="text-xs font-black text-ink">${name}</h4>
            <span class="status-pill ${ok ? 'status-good' : ok === null ? 'status-info' : 'status-warn'}">${ok ? 'Present' : ok === null ? 'Unavailable' : 'Not returned'}</span>
          </div>
          <p class="code-line mt-2">${value}</p>
        </article>
      `
    )
    .join('');

  qs('#threat-grid').innerHTML = Object.entries(data.threats)
    .map(
      ([label, value]) => `
        <article class="metric-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  qs('#mail-status').className = 'status-pill status-info';
  qs('#mail-status').textContent = 'DNS records';
  qs('#mail-grid').innerHTML = Object.entries(data.mail)
    .filter(([key]) => key !== 'score')
    .map(
      ([label, value]) => `
        <article class="data-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  qs('#quality-bars').innerHTML = [
    ['Performance', data.scores.performance, data.scoresByStrategy?.mobile?.performance, data.scoresByStrategy?.desktop?.performance],
    ['Accessibility', data.scores.accessibility, data.scoresByStrategy?.mobile?.accessibility, data.scoresByStrategy?.desktop?.accessibility],
    ['Best practices', data.scores.bestPractices, data.scoresByStrategy?.mobile?.bestPractices, data.scoresByStrategy?.desktop?.bestPractices],
    ['SEO', data.scores.seo, data.scoresByStrategy?.mobile?.seo, data.scoresByStrategy?.desktop?.seo]
  ]
    .map(
      ([label, score, mobile, desktop]) => `
        <div>
          <div class="flex items-center justify-between gap-3">
            <p class="text-sm font-semibold text-ink">${label}</p>
            <p class="text-sm font-semibold text-ink">${typeof score === 'number' ? score : 'N/A'}</p>
          </div>
          <p class="mt-1 text-[10px] font-bold uppercase text-muted">Mobile ${formatStrategyScore(mobile)} · Desktop ${formatStrategyScore(desktop)}</p>
          <div class="mt-2 h-1.5 overflow-hidden rounded-full" style="background:var(--line)">
            <div class="h-full rounded-full" style="width:${typeof score === 'number' ? score : 0}%;background:var(--accent)"></div>
          </div>
        </div>
      `
    )
    .join('');

  qs('#crawler-grid').innerHTML = pairGrid(data.crawler);
  qs('#server-grid').innerHTML = pairGrid(data.server);
  qs('#ports-list').innerHTML = data.ports
    .map(
      ([port, service, status, note]) => `
        <article class="grid gap-2 rounded-md border border-line bg-field p-2 sm:grid-cols-[48px_72px_82px_1fr]">
          <p class="font-mono text-sm font-semibold text-ink">${port}</p>
          <p class="text-xs font-black text-ink">${service}</p>
          <p class="text-xs font-bold text-muted">${status}</p>
          <p class="text-xs text-muted">${note}</p>
        </article>
      `
    )
    .join('');

  qs('#tech-grid').innerHTML = Object.entries(data.tech)
    .map(
      ([label, value]) => `
        <article class="rounded-md border border-line bg-field p-2">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  qs('#extra-grid').innerHTML = Object.entries(data.extras)
    .map(
      ([label, value]) => `
        <article class="metric-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  // Performance / Core Web Vitals
  qs('#performance-grid').innerHTML = Object.entries(data.performanceMetrics)
    .map(
      ([label, value]) => `
        <article class="data-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  // Server features
  qs('#server-features-grid').innerHTML = Object.entries(data.serverFeatures)
    .map(
      ([label, value]) => `
        <article class="data-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  // HTTP Protocols
  qs('#protocols-grid').innerHTML = pairGrid(data.httpProtocols);

  // HSTS Preload
  qs('#hsts-preload-grid').innerHTML = pairGrid(data.hstsPreload);

  // HTTP response
  qs('#redirect-chain-list').innerHTML = pairGrid(data.httpResponse);

  // Domain Rank
  qs('#rank-grid').innerHTML = pairGrid(data.domainRank);

  // Archive History
  qs('#archive-grid').innerHTML = pairGrid(data.archiveHistory);

  // Network / ASN
  qs('#network-grid').innerHTML = pairGrid(data.networkInfo);

  // Name servers
  qs('#ns-locations-list').innerHTML = data.nameServers?.length
    ? data.nameServers.map((name) => `<article class="data-card"><p class="code-line">${name}</p></article>`).join('')
    : `<p class="text-xs text-muted">${data.nameServers ? 'No NS records returned.' : 'DNS lookup unavailable.'}</p>`;

  // Global Latency
  qs('#latency-grid').innerHTML = data.latencyRegions
    .map(
      (item) => {
        const hasLatency = typeof item.latency === 'number';
        return `
          <article class="metric-card">
            <p class="label">${item.region}</p>
            <p class="text-2xl font-black text-ink">${hasLatency ? item.latency : 'N/A'}${hasLatency ? '<span class="text-xs font-bold text-muted">ms</span>' : ''}</p>
            <div class="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-300/40">
              <div class="h-full rounded-full" style="width:${hasLatency ? Math.min(100, item.latency / 3) : 0}%;background:var(--accent)"></div>
            </div>
          </article>
        `;
      }
    )
    .join('');

  // Carbon Footprint
  qs('#carbon-grid').innerHTML = Object.entries(data.carbonDetail)
    .map(
      ([label, value]) => `
        <article class="metric-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  // Accessibility
  qs('#accessibility-grid').innerHTML = pairGrid(data.accessibilityAnalysis);

  // Related domain ownership
  qs('#associated-grid').innerHTML = pairGrid(data.associatedDomains);

  // DNS Propagation
  qs('#dns-propagation-list').innerHTML = data.dnsPropagation
    .map(
      (item) => `
        <article class="grid gap-2 rounded-md border border-line bg-field p-2 sm:grid-cols-[1fr_2fr_2fr]">
          <p class="text-xs font-black text-ink">${item.server}</p>
          <p class="code-line">A: ${item.v4 ? item.v4.join(', ') || 'No records returned' : 'Unavailable'}</p>
          <p class="code-line">AAAA: ${item.v6 ? item.v6.join(', ') || 'No records returned' : 'Unavailable'}</p>
        </article>
      `
    )
    .join('');

  // Security.txt
  qs('#security-txt-grid').innerHTML = pairGrid(data.securityTxtDetail);

  // Link Analysis
  qs('#links-grid').innerHTML = Object.entries(data.linkAnalysis)
    .map(
      ([label, value]) => `
        <article class="metric-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  // Data Sources
  qs('#data-sources-grid').innerHTML = Object.entries(data.dataSourcesUsed)
    .map(([label, value]) => {
      const isReal = value.startsWith('Real');
      const isUnavailable = /^(Unavailable|Requires|Skipped|Disabled)/.test(value);
      return `
        <article class="data-card">
          <div class="flex items-center justify-between gap-2">
            <p class="label">${label}</p>
            <span class="status-pill ${isReal ? 'status-good' : isUnavailable ? 'status-info' : 'status-warn'}">${isReal ? 'Measured' : isUnavailable ? 'Unavailable' : 'Info'}</span>
          </div>
          <p class="value mt-1 text-[11px]">${value}</p>
        </article>
      `;
    })
    .join('');

  qs('#raw-report').textContent = raw;
  emptyState.classList.add('hidden');
  reportView.classList.remove('hidden');
  summaryRail.classList.remove('hidden');
  reportNav.classList.remove('hidden');
}

async function run(domain) {
  if (submitButton.disabled) return;
  const normalized = normalizeDomain(domain);
  if (!isValidDomain(normalized)) {
    error.textContent = 'Enter a valid domain, for example domain.com';
    error.classList.remove('hidden');
    return;
  }

  error.classList.add('hidden');
  input.value = normalized;
  submitButton.disabled = true;
  submitButton.textContent = 'Analyzing…';
  saveDomain(normalized);
  showLoading();

  try {
    setProgress(20, 'Collecting data…');
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: normalized })
    });
    setProgress(78, 'Processing live measurements…');
    const report = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(report?.error || `Domain analysis service returned HTTP ${response.status}.`);
    }
    if (!report) throw new Error('The domain analysis service did not return a report.');
    setProgress(100, 'Rendering report…');
    renderReport(report);
  } catch (e) {
    console.error('analyze API error:', e);
    error.textContent = e instanceof Error ? e.message : 'Analysis failed. Check the console for details.';
    error.classList.remove('hidden');
  } finally {
    hideLoading();
    submitButton.disabled = false;
    submitButton.textContent = 'Analyze';
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  run(input.value);
});

historyList.addEventListener('click', (event) => {
  const button = event.target.closest('[data-domain]');
  if (button) run(button.dataset.domain);
});

clearHistoryButton.addEventListener('click', () => {
  try { localStorage.removeItem(storageKey); } catch {}
  renderHistory();
});

themeToggle.addEventListener('click', () => {
  const isDark = document.documentElement.classList.contains('dark');
  setTheme(isDark ? 'light' : 'dark');
});

initTheme();
renderHistory();
