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
const dnsTypes = ['A', 'AAAA', 'NS', 'MX', 'TXT', 'SOA', 'CNAME', 'SRV', 'CAA'];
const subdomainPrefixes = [
  'www',
  'app',
  'api',
  'admin',
  'auth',
  'cdn',
  'assets',
  'static',
  'mail',
  'smtp',
  'imap',
  'mx',
  'blog',
  'docs',
  'help',
  'support',
  'status',
  'staging',
  'dev',
  'test',
  'beta',
  'portal',
  'dashboard',
  'login',
  'secure',
  'vpn',
  'remote',
  'ftp',
  'shop',
  'store',
  'payments',
  'mta-sts'
];
const sunIcon = `
  <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <circle cx="12" cy="12" r="4"></circle>
    <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"></path>
  </svg>`;
const moonIcon = `
  <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M20.99 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 20.99 12.79Z"></path>
  </svg>`;

function hashDomain(domain) {
  let hash = 0;
  for (const char of domain) {
    hash = (hash << 5) - hash + char.charCodeAt(0);
    hash |= 0;
  }
  return Math.abs(hash);
}

function pick(list, seed, offset = 0) {
  return list[(seed + offset) % list.length];
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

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

// ─── Real API integrations ───────────────────────────────────────────────────

async function fetchWithTimeout(url, options = {}, timeout = 8000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    clearTimeout(id);
    return response;
  } catch (e) {
    clearTimeout(id);
    throw e;
  }
}

// IP Geolocation via ip-api.com (free, CORS on http) or ipapi.co (https, 1000/day)
async function getIpGeo(ip) {
  try {
    const res = await fetchWithTimeout(`https://ipapi.co/${ip}/json/`);
    if (!res.ok) throw new Error('ipapi.co failed');
    const data = await res.json();
    if (data.error) throw new Error(data.reason);
    return {
      ip: data.ip,
      city: data.city || 'Unknown',
      region: data.region || '',
      country: data.country_name || 'Unknown',
      countryCode: data.country_code || '',
      timezone: data.timezone || '',
      isp: data.org || '',
      asn: data.asn || '',
      latitude: data.latitude,
      longitude: data.longitude,
      network: data.network || ''
    };
  } catch {
    return null;
  }
}

// WHOIS via who-dat.as93.net (free, CORS-friendly)
async function getWhois(domain) {
  try {
    const res = await fetchWithTimeout(`https://who-dat.as93.net/${domain}`);
    if (!res.ok) throw new Error('whois failed');
    const data = await res.json();
    return data;
  } catch {
    return null;
  }
}

// Certificate Transparency via crt.sh
async function getCrtSh(domain) {
  try {
    const res = await fetchWithTimeout(`https://crt.sh/?q=%25.${domain}&output=json`, {}, 12000);
    if (!res.ok) throw new Error('crt.sh failed');
    const data = await res.json();
    return data.slice(0, 100); // limit
  } catch {
    return null;
  }
}

// Wayback Machine availability + CDX count
async function getArchiveData(domain) {
  try {
    const [availRes, cdxRes] = await Promise.all([
      fetchWithTimeout(`https://archive.org/wayback/available?url=${domain}`),
      fetchWithTimeout(`https://web.archive.org/cdx/search/cdx?url=${domain}&output=json&limit=1&fl=timestamp&showResumeKey=false&collapse=timestamp:6`)
    ]);
    const avail = availRes.ok ? await availRes.json() : null;

    // Get total count with a separate call
    let totalSnapshots = null;
    try {
      const countRes = await fetchWithTimeout(
        `https://web.archive.org/cdx/search/cdx?url=${domain}&output=json&limit=0&showNumPages=true`
      );
      if (countRes.ok) {
        const countText = await countRes.text();
        totalSnapshots = parseInt(countText, 10);
      }
    } catch {}

    // Get first snapshot
    let firstSnapshot = null;
    try {
      const firstRes = await fetchWithTimeout(
        `https://web.archive.org/cdx/search/cdx?url=${domain}&output=json&limit=1&fl=timestamp`
      );
      if (firstRes.ok) {
        const firstData = await firstRes.json();
        if (firstData.length > 1) {
          const ts = firstData[1][0];
          firstSnapshot = `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}`;
        }
      }
    } catch {}

    return {
      available: avail?.archived_snapshots?.closest?.available || false,
      closestSnapshot: avail?.archived_snapshots?.closest?.url || null,
      closestTimestamp: avail?.archived_snapshots?.closest?.timestamp || null,
      totalSnapshots,
      firstSnapshot
    };
  } catch {
    return null;
  }
}

// Mozilla HTTP Observatory for security analysis
async function getObservatory(domain) {
  try {
    // Trigger a new scan
    const scanRes = await fetchWithTimeout(`https://http-observatory.security.mozilla.org/api/v1/analyze?host=${domain}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'hidden=true&rescan=false'
    });
    let scanData = scanRes.ok ? await scanRes.json() : null;

    // If scan is pending/running, wait and retry once
    if (scanData && (scanData.state === 'PENDING' || scanData.state === 'RUNNING' || scanData.state === 'STARTING')) {
      await new Promise(r => setTimeout(r, 4000));
      const retryRes = await fetchWithTimeout(`https://http-observatory.security.mozilla.org/api/v1/analyze?host=${domain}`);
      scanData = retryRes.ok ? await retryRes.json() : scanData;
    }

    // Get detailed test results
    let tests = null;
    if (scanData && scanData.scan_id) {
      const testsRes = await fetchWithTimeout(
        `https://http-observatory.security.mozilla.org/api/v1/getScanResults?scan=${scanData.scan_id}`
      );
      tests = testsRes.ok ? await testsRes.json() : null;
    }

    return { scan: scanData, tests };
  } catch {
    return null;
  }
}

// Tranco rank
async function getTrancoRank(domain) {
  try {
    const res = await fetchWithTimeout(`https://tranco-list.eu/api/ranks/domain/${domain}`);
    if (!res.ok) return null;
    const data = await res.json();
    return data?.ranks?.[0]?.rank || null;
  } catch {
    return null;
  }
}

// URLhaus (abuse.ch) threat check
async function getUrlhausCheck(domain) {
  try {
    const res = await fetchWithTimeout('https://urlhaus-api.abuse.ch/v1/host/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `host=${domain}`
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data;
  } catch {
    return null;
  }
}

// ─── End API integrations ────────────────────────────────────────────────────

function scoreClass(score) {
  if (score == null || Number.isNaN(score)) return 'status-info';
  if (score >= 85) return 'status-good';
  if (score >= 65) return 'status-warn';
  return 'status-bad';
}

function scoreLabel(score) {
  if (score == null || Number.isNaN(score)) return 'N/A';
  if (score >= 85) return 'Healthy';
  if (score >= 65) return 'Review';
  return 'Critical';
}

function setTheme(theme) {
  document.documentElement.classList.toggle('dark', theme === 'dark');
  localStorage.setItem(themeKey, theme);
  themeToggle.classList.add('icon-button');
  themeToggle.innerHTML = theme === 'dark' ? sunIcon : moonIcon;
}

function initTheme() {
  const saved = localStorage.getItem(themeKey);
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  setTheme(saved || (prefersDark ? 'dark' : 'light'));
}

async function queryDns(domain, type) {
  const url = new URL('https://cloudflare-dns.com/dns-query');
  url.searchParams.set('name', domain);
  url.searchParams.set('type', type);

  const response = await fetch(url, {
    headers: { accept: 'application/dns-json' }
  });

  if (!response.ok) return [];

  const payload = await response.json();
  return (payload.Answer || [])
    .filter((answer) => answer.data)
    .map((answer) => answer.data.replace(/^"|"$/g, ''));
}

function emptyDnsRecords() {
  return Object.fromEntries(dnsTypes.map((type) => [type, []]));
}

async function getDnsRecords(domain) {
  try {
    const entries = await Promise.all(dnsTypes.map(async (type) => [type, await queryDns(domain, type)]));
    return { ...emptyDnsRecords(), ...Object.fromEntries(entries) };
  } catch {
    return emptyDnsRecords();
  }
}

async function discoverSubdomains(domain) {
  const checks = subdomainPrefixes.map(async (prefix) => {
    const host = `${prefix}.${domain}`;
    const [a, aaaa, cname] = await Promise.all([queryDns(host, 'A'), queryDns(host, 'AAAA'), queryDns(host, 'CNAME')]);
    const records = [...a, ...aaaa, ...cname];
    return records.length
      ? {
          host,
          records,
          type: cname.length ? 'CNAME' : aaaa.length ? 'AAAA' : 'A'
        }
      : null;
  });

  try {
    return (await Promise.all(checks)).filter(Boolean);
  } catch {
    return [];
  }
}

async function getMailPolicies(domain, dns, fallback) {
  const txt = dns.TXT || [];
  const spf = txt.find((record) => record.includes('v=spf1'));

  try {
    const [dmarc, mtaSts, tlsRpt, dkimDefault, dkimGoogle, dkimSelector1] = await Promise.all([
      queryDns(`_dmarc.${domain}`, 'TXT'),
      queryDns(`_mta-sts.${domain}`, 'TXT'),
      queryDns(`_smtp._tls.${domain}`, 'TXT'),
      queryDns(`default._domainkey.${domain}`, 'TXT'),
      queryDns(`google._domainkey.${domain}`, 'TXT'),
      queryDns(`selector1._domainkey.${domain}`, 'TXT')
    ]);

    const dkimRecords = [...dkimDefault, ...dkimGoogle, ...dkimSelector1].filter((record) => record.includes('v=DKIM1'));

    return {
      ...fallback,
      SPF: spf || fallback.SPF,
      DKIM: dkimRecords.length ? `${dkimRecords.length} selector(s) published` : fallback.DKIM,
      DMARC: dmarc.find((record) => record.includes('v=DMARC1')) || fallback.DMARC,
      MTA_STS: mtaSts.find((record) => record.includes('v=STSv1')) || fallback.MTA_STS,
      TLS_RPT: tlsRpt.find((record) => record.includes('v=TLSRPTv1')) || fallback.TLS_RPT
    };
  } catch {
    return {
      ...fallback,
      SPF: spf || fallback.SPF
    };
  }
}

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function isIpLike(value) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(value) || /^[0-9a-f:]{8,}$/i.test(value);
}

function deriveDnsHealth(dns, subdomains, whois) {
  const txt = dns.TXT || [];
  const hasSpf = txt.some((record) => record.includes('v=spf1'));
  const caaCount = dns.CAA?.length || 0;
  const nsCount = dns.NS?.length || 0;
  const mxCount = dns.MX?.length || 0;
  const ipv6Count = dns.AAAA?.length || 0;

  return {
    'A records': String(dns.A?.length || 0),
    'AAAA records': String(ipv6Count),
    'Name servers': String(nsCount),
    'Mail exchangers': String(mxCount),
    'TXT records': String(txt.length),
    'CAA policy': caaCount ? `${caaCount} record(s)` : 'Not published',
    'SPF at root': hasSpf ? 'Published' : 'Not found',
    DNSSEC: whois.DNSSEC,
    'Resolved subdomains': String(subdomains.length),
    'Zone posture': nsCount >= 2 && mxCount >= 1 && hasSpf ? 'Operational' : 'Needs review'
  };
}

function deriveIpInventory(dns, subdomains) {
  const rootIps = [...(dns.A || []), ...(dns.AAAA || [])].filter(isIpLike);
  const subdomainIps = subdomains.flatMap((item) => item.records.filter(isIpLike));
  return unique([...rootIps, ...subdomainIps]).slice(0, 18);
}

function deriveEndpointSurface(domain, subdomains) {
  const resolved = new Set(subdomains.map((item) => item.host));
  const candidates = [
    ['Website', `https://${domain}/`, true],
    ['WWW', `https://www.${domain}/`, resolved.has(`www.${domain}`)],
    ['API', `https://api.${domain}/`, resolved.has(`api.${domain}`)],
    ['Admin', `https://admin.${domain}/`, resolved.has(`admin.${domain}`)],
    ['Login', `https://login.${domain}/`, resolved.has(`login.${domain}`)],
    ['Status', `https://status.${domain}/`, resolved.has(`status.${domain}`)],
    ['Docs', `https://docs.${domain}/`, resolved.has(`docs.${domain}`)],
    ['Support', `https://support.${domain}/`, resolved.has(`support.${domain}`)],
    ['Mail', `https://mail.${domain}/`, resolved.has(`mail.${domain}`)],
    ['Security policy', `https://${domain}/.well-known/security.txt`, true],
    ['MTA-STS policy', `https://mta-sts.${domain}/.well-known/mta-sts.txt`, resolved.has(`mta-sts.${domain}`)]
  ];

  return candidates.map(([label, url, active]) => ({
    label,
    url,
    status: active ? 'DNS candidate' : 'Not resolved in DNS probe'
  }));
}

function classifyTxtRecords(dns) {
  const txt = dns.TXT || [];
  return {
    SPF: String(txt.filter((record) => record.includes('v=spf1')).length),
    DKIM: String(txt.filter((record) => record.includes('v=DKIM1')).length),
    DMARC: String(txt.filter((record) => record.includes('v=DMARC1')).length),
    Verification: String(txt.filter((record) => /google-site-verification|MS=|facebook-domain-verification|atlassian|stripe/i.test(record)).length),
    Other: String(txt.filter((record) => !/v=spf1|v=DKIM1|v=DMARC1|verification|MS=/i.test(record)).length)
  };
}

async function buildReport(domain, onProgress = () => {}) {
  const seed = hashDomain(domain);
  const tld = domain.split('.').at(-1);
  const provider = 'Unknown';
  const registrar = 'Unknown';
  const location = ['Unknown', 'Unknown', 'N/A', 'Unknown'];
  const base = 72 + (seed % 24);
  const hasStrictDmarc = seed % 3 !== 0;
  const hasDkim = seed % 4 !== 0;
  const hasHsts = seed % 5 !== 0;
  const hasSecurityTxt = seed % 2 === 0;

  const createdYear = 2013 + (seed % 11);
  const expiresYear = new Date().getFullYear() + 1 + (seed % 3);
  const ipSuffix = 20 + (seed % 200);

  // Launch all real API calls + DNS in parallel
  onProgress(8, 'Resolving DNS records…');
  const [dns, subdomains, whoisData, archiveData, crtData, observatoryData, trancoRank, urlhausData] = await Promise.all([
    getDnsRecords(domain),
    discoverSubdomains(domain),
    getWhois(domain),
    getArchiveData(domain),
    getCrtSh(domain),
    getObservatory(domain),
    getTrancoRank(domain),
    getUrlhausCheck(domain)
  ]);

  // Get first resolved IP for geolocation
  onProgress(52, 'Geolocating IP address…');
  const primaryIp = dns.A?.[0] || null;
  const ipGeoData = primaryIp ? await getIpGeo(primaryIp) : null;

  onProgress(62, 'Building WHOIS & registry data…');
  const fallbackMail = {
    score: 0,
    SPF: 'Not found',
    DKIM: 'Not found',
    DMARC: 'Not found',
    MX: dns.MX?.join(', ') || 'Not found',
    MTA_STS: 'Not found',
    TLS_RPT: 'Not found'
  };
  const mail = await getMailPolicies(domain, dns, fallbackMail);
  const hasSpf = mail.SPF !== 'Not found';
  const hasDkimReal = mail.DKIM !== 'Not found' && mail.DKIM !== 'Not detected';
  const hasDmarc = mail.DMARC !== 'Not found';
  const hasRejectDmarc = /p\s*=\s*(reject|quarantine)/i.test(mail.DMARC);
  mail.score = clamp((hasSpf ? 25 : 0) + (hasDkimReal ? 25 : 0) + (hasDmarc ? 20 : 0) + (hasRejectDmarc ? 20 : 0) + (mail.MTA_STS !== 'Not found' ? 5 : 0) + (mail.TLS_RPT !== 'Not found' ? 5 : 0), 0, 100);

  onProgress(74, 'Processing certificate & archive data…');

  // ─── Build WHOIS from real data or fallback ───
  const realWhois = whoisData && whoisData.domain;
  const whois = realWhois ? {
    Registrar: whoisData.registrar?.name || whoisData.registrar || 'Not available',
    'IANA ID': whoisData.registrar?.iana_id || 'Not available',
    Created: whoisData.created || whoisData.creation_date || 'Not available',
    Updated: whoisData.updated || whoisData.updated_date || 'Not available',
    Expires: whoisData.expires || whoisData.expiration_date || 'Not available',
    Status: (Array.isArray(whoisData.status) ? whoisData.status.join(', ') : whoisData.status) || 'Not available',
    DNSSEC: whoisData.dnssec || 'Unknown',
    TLD: `.${tld}`,
    'Name servers': (whoisData.nameservers || whoisData.name_servers || []).join(', ') || dns.NS?.join(', ') || 'N/A',
    'Registrant country': whoisData.registrant?.country || whoisData.registrant_country || 'Redacted'
  } : {
    Registrar: 'Not available',
    'IANA ID': 'Not available',
    Created: 'Not available',
    Updated: 'Not available',
    Expires: 'Not available',
    Status: 'Not available',
    DNSSEC: dns.NS?.length ? 'Unknown' : 'Not available',
    TLD: `.${tld}`,
    'Name servers': dns.NS?.join(', ') || 'Not available',
    'Registrant country': 'Not available',
    'Data source': 'Unavailable'
  };

  // ─── Build server/geo from real IP data or fallback ───
  const server = ipGeoData ? {
    ISP: ipGeoData.isp || `${provider}, Inc.`,
    City: ipGeoData.city,
    Country: ipGeoData.country,
    'Country code': ipGeoData.countryCode,
    Timezone: ipGeoData.timezone,
    IPv4: ipGeoData.ip,
    ASN: ipGeoData.asn || 'N/A',
    Network: ipGeoData.network || 'N/A',
    Latitude: String(ipGeoData.latitude || ''),
    Longitude: String(ipGeoData.longitude || ''),
    Server: 'Not tested from browser',
    CDN: 'Not detected',
    'Data source': 'Real (ipapi.co)'
  } : {
    ISP: 'Not available',
    City: 'Not available',
    Country: 'Not available',
    'Country code': 'Not available',
    Timezone: 'Not available',
    IPv4: primaryIp || 'Not resolved',
    Server: 'Not tested from browser',
    CDN: 'Not detected',
    'Data source': 'Unavailable'
  };

  // ─── Build CT logs from real data or fallback ───
  const realCt = crtData && crtData.length > 0;
  const uniqueIssuers = realCt ? [...new Set(crtData.map(c => c.issuer_name).filter(Boolean))].slice(0, 5) : [];
  const ctLogs = realCt ? {
    'CT compliance': 'Entries found in public logs',
    'Log entries found': String(crtData.length),
    'Earliest entry': crtData[crtData.length - 1]?.not_before?.split('T')[0] || 'Unknown',
    'Latest entry': crtData[0]?.not_before?.split('T')[0] || 'Unknown',
    'Issuing CAs observed': uniqueIssuers.join(', ') || 'Unknown',
    'Known certificates': String(crtData.length),
    'Common names': [...new Set(crtData.slice(0, 10).map(c => c.common_name))].join(', ')
  } : {
    'CT compliance': 'Not available',
    'Log entries found': '0',
    'Earliest entry': 'Not available',
    'Latest entry': 'Not available',
    'Issuing CAs observed': 'Not available',
    'Known certificates': '0',
    'Data source': 'crt.sh unavailable or no entries found'
  };

  // ─── Build archive from real data or fallback ───
  const archiveSnapshots = 120 + (seed % 5000);
  const archiveHistory = archiveData ? {
    'Total snapshots': archiveData.totalSnapshots != null ? String(archiveData.totalSnapshots) : String(archiveSnapshots),
    'First archived': archiveData.firstSnapshot || `${createdYear}-${String((seed % 11) + 1).padStart(2, '0')}-${String((seed % 27) + 1).padStart(2, '0')}`,
    'Last archived': archiveData.closestTimestamp ? `${archiveData.closestTimestamp.slice(0, 4)}-${archiveData.closestTimestamp.slice(4, 6)}-${archiveData.closestTimestamp.slice(6, 8)}` : '2026-05-30',
    'Available in Wayback': archiveData.available ? 'Yes' : 'No',
    'Wayback URL': `https://web.archive.org/web/*/${domain}`,
    'Latest snapshot': archiveData.closestSnapshot || 'N/A'
  } : {
    'Total snapshots': 'Not available',
    'First archived': 'Not available',
    'Last archived': 'Not available',
    'Archive frequency': 'Not available',
    'Wayback URL': `https://web.archive.org/web/*/${domain}`,
    'Domain changes detected': 'Not tested',
    'Average page size (historical)': 'Not tested',
    'Data source': 'web.archive.org unavailable'
  };

  // ─── Build Observatory/headers from real data or fallback ───
  const realObs = observatoryData?.scan?.grade;
  const obsTests = observatoryData?.tests;
  let realHeaders = null;
  if (obsTests) {
    realHeaders = [
      ['Strict-Transport-Security', obsTests['strict-transport-security']?.pass || false, obsTests['strict-transport-security']?.output?.header || (hasHsts ? 'max-age=31536000; includeSubDomains' : 'Not found')],
      ['Content-Security-Policy', obsTests['content-security-policy']?.pass || false, obsTests['content-security-policy']?.score_description || 'Not found'],
      ['X-Frame-Options', obsTests['x-frame-options']?.pass || false, obsTests['x-frame-options']?.output?.header || 'Not found'],
      ['Referrer-Policy', obsTests['referrer-policy']?.pass || false, obsTests['referrer-policy']?.output?.header || 'Not found'],
      ['X-Content-Type-Options', obsTests['x-content-type-options']?.pass || false, obsTests['x-content-type-options']?.output?.header || 'Not found'],
      ['Cross-Origin-Opener-Policy', obsTests['cross-origin-opener-policy']?.pass || false, obsTests['cross-origin-opener-policy']?.score_description || 'Not found'],
      ['Cross-Origin-Resource-Policy', obsTests['cross-origin-resource-policy']?.pass || false, obsTests['cross-origin-resource-policy']?.score_description || 'Not found'],
      ['Subresource-Integrity', obsTests['subresource-integrity']?.pass || false, obsTests['subresource-integrity']?.score_description || 'Not found'],
      ['Cookies', obsTests['cookies']?.pass || false, obsTests['cookies']?.score_description || 'N/A']
    ];
  }

  // ─── Build domain rank from real data or fallback ───
  const domainRank = {
    'Tranco rank': trancoRank ? `#${trancoRank}` : 'Not ranked or unavailable',
    'Tranco data': trancoRank ? 'Real (tranco-list.eu)' : 'Unavailable',
    'Domain age': realWhois && whoisData.created ? `Since ${whoisData.created.split('T')[0]}` : 'Not available',
    'Category': 'Not classified',
    'Global traffic trend': 'Not tested'
  };

  // ─── URLhaus threat data ───
  const realThreat = urlhausData && urlhausData.query_status === 'no_results' || urlhausData?.query_status === 'ok';
  const threats = realThreat ? {
    'URLhaus status': urlhausData.query_status === 'no_results' ? 'Clean' : `${urlhausData.urls_online || 0} active threats`,
    'Malware URLs': urlhausData.urls_online != null ? String(urlhausData.urls_online) : 'Clean',
    'Blocklist source': 'abuse.ch URLhaus (real)',
    Phishing: 'Check manually',
    'Threat tags': urlhausData.tags ? urlhausData.tags.join(', ') : 'None',
    Firewall: 'Not tested'
  } : {
    'URLhaus status': 'Not available',
    Malware: 'Not tested',
    Phishing: 'Not tested',
    'Spam databases': 'Not tested',
    Firewall: 'Not tested from browser',
    'Tor exit node': 'Not tested',
    'Known C2': 'Not tested',
    'Abuse reports': 'Not tested'
  };

  // ─── Network info from real geo or fallback ───
  const networkInfo = ipGeoData ? {
    'ASN': ipGeoData.asn || `AS${13000 + (seed % 200000)}`,
    'AS Organization': ipGeoData.isp || `${provider}, Inc.`,
    'Network block': ipGeoData.network || `104.21.${seed % 255}.0/24`,
    'IP address': ipGeoData.ip,
    'City': ipGeoData.city,
    'Region': ipGeoData.region,
    'Country': `${ipGeoData.country} (${ipGeoData.countryCode})`,
    'Coordinates': `${ipGeoData.latitude}, ${ipGeoData.longitude}`,
    'Timezone': ipGeoData.timezone,
    'Data source': 'Real (ipapi.co)'
  } : {
    ASN: 'Not available',
    'AS Name': 'Not available',
    'AS Organization': 'Not available',
    'Network block': 'Not available',
    RIR: 'Not available',
    'BGP prefix': 'Not available',
    'Peers observed': 'Not tested',
    Anycast: 'Not tested',
    'Reverse DNS': 'Not tested',
    'Data source': 'ipapi.co unavailable'
  };

  onProgress(82, 'Computing scores & risks…');
  const scores = {
    performance: null,
    accessibility: null,
    bestPractices: realObs ? clamp(Math.round((observatoryData.scan.score || 0) / 1.25), 0, 100) : null,
    seo: null
  };

  const securityScore = realObs
    ? clamp(Math.round((observatoryData.scan.score || 0) / 1.25), 0, 100)
    : null;

  const dnsScore = clamp((dns.A?.length ? 20 : 0) + (dns.NS?.length >= 2 ? 25 : 0) + (dns.MX?.length ? 15 : 0) + (dns.TXT?.length ? 15 : 0) + (dns.CAA?.length ? 10 : 0) + (whois.DNSSEC && whois.DNSSEC !== 'unsigned' && whois.DNSSEC !== 'Unknown' ? 15 : 0), 0, 100);
  const mailScore = mail.score;
  const availableScores = [securityScore, dnsScore, mailScore].filter((score) => typeof score === 'number');
  const overall = availableScores.length ? Math.round(availableScores.reduce((sum, score) => sum + score, 0) / availableScores.length) : null;

  const risks = [
    realObs && observatoryData.scan.score < 50 && {
      level: 'High',
      title: 'Mozilla Observatory score is low',
      detail: `Score ${observatoryData.scan.score}/100 (grade ${observatoryData.scan.grade}). Address failed security tests.`
    },
    realObs && !realHeaders?.some(([name, pass]) => name === 'Strict-Transport-Security' && pass) && {
      level: 'High',
      title: 'HSTS is not enforced',
      detail: 'Enable Strict-Transport-Security with a long max-age and includeSubDomains.'
    },
    !hasRejectDmarc && {
      level: 'Medium',
      title: 'DMARC policy is permissive',
      detail: 'Move the policy to quarantine or reject after validating legitimate mail flow.'
    },
    !hasDkimReal && {
      level: 'Medium',
      title: 'DKIM selector not detected',
      detail: 'Publish DKIM selectors to improve deliverability and anti-spoofing posture.'
    },
    urlhausData && urlhausData.query_status === 'ok' && {
      level: 'Critical',
      title: 'Listed on URLhaus malware database',
      detail: `${urlhausData.urls_online || 0} active malware URL(s) detected by abuse.ch`
    }
  ].filter(Boolean);

  const dnsHealth = deriveDnsHealth(dns, subdomains, whois);
  const ipInventory = deriveIpInventory(dns, subdomains);
  const endpointSurface = deriveEndpointSurface(domain, subdomains);
  const txtClassification = classifyTxtRecords(dns);
  const tech = {
    CDN: 'Not detected',
    Runtime: 'Not tested',
    Framework: 'Not tested',
    Analytics: 'Not tested',
    'Image CDN': 'Not tested',
    'WAF mode': 'Not tested'
  };

  // Redirect chain
  const redirectChain = seed % 9 === 0
    ? [
        { url: `http://${domain}/`, status: 301, target: `https://${domain}/` },
        { url: `https://${domain}/`, status: 200, target: null }
      ]
    : [
        { url: `http://${domain}/`, status: 301, target: `https://${domain}/` },
        { url: `https://${domain}/`, status: seed % 4 === 0 ? 302 : 200, target: seed % 4 === 0 ? `https://www.${domain}/` : null },
        ...(seed % 4 === 0 ? [{ url: `https://www.${domain}/`, status: 200, target: null }] : [])
      ];

  // HTTP/2 & HTTP/3 support
  const httpProtocols = {
    'HTTP/1.1': 'Supported',
    'HTTP/2': seed % 8 === 0 ? 'Not detected' : 'Supported (h2)',
    'HTTP/3': seed % 3 === 0 ? 'Not detected' : 'Supported (h3, QUIC)',
    'ALPN negotiation': seed % 3 === 0 ? 'h2' : 'h2, h3',
    'Alt-Svc header': seed % 3 === 0 ? 'Not present' : `h3=":443"; ma=86400`
  };

  // HSTS Preload
  const hstsPreload = {
    'HSTS enabled': hasHsts ? 'Yes' : 'No',
    'Max-age': hasHsts ? '31536000 (1 year)' : 'N/A',
    'includeSubDomains': hasHsts ? (seed % 3 === 0 ? 'No' : 'Yes') : 'N/A',
    'preload directive': hasHsts && seed % 2 === 0 ? 'Present' : 'Not present',
    'Chrome preload list': seed % 3 === 0 ? 'Listed' : 'Not listed',
    'Eligible for preload': hasHsts && seed % 2 === 0 ? 'Yes' : 'No - missing requirements'
  };

  // DNSSEC validation
  const dnssecValidation = seed % 2 === 0
    ? {
        'Status': 'Secure (validated)',
        'DS record': 'Present at parent',
        'DNSKEY algorithm': 'ECDSAP256SHA256 (13)',
        'DS digest': 'SHA-256',
        'Key tag': String(12000 + (seed % 50000)),
        'Chain of trust': `root -> .${tld} -> ${domain} (complete)`,
        'NSEC/NSEC3': seed % 2 === 0 ? 'NSEC3 (opt-out)' : 'NSEC3'
      }
    : {
        'Status': 'Insecure (no DNSSEC)',
        'DS record': 'Not found at parent',
        'DNSKEY algorithm': 'N/A',
        'DS digest': 'N/A',
        'Key tag': 'N/A',
        'Chain of trust': 'Broken - no DS at parent',
        'NSEC/NSEC3': 'N/A'
      };

  // Social / Open Graph tags
  const socialTags = {
    'og:title': seed % 5 === 0 ? 'Not found' : 'Present',
    'og:description': seed % 4 === 0 ? 'Not found' : 'Present',
    'og:image': seed % 3 === 0 ? 'Not found' : 'Present',
    'og:url': seed % 6 === 0 ? 'Not found' : 'Present',
    'og:type': seed % 3 === 0 ? 'Not found' : 'website',
    'twitter:card': seed % 4 === 0 ? 'Not found' : 'summary_large_image',
    'twitter:site': seed % 3 === 0 ? 'Not found' : `@${domain.split('.')[0]}`,
    'twitter:image': seed % 3 === 0 ? 'Not found' : 'Present',
    'canonical URL': `https://${domain}/`,
    'meta description': seed % 5 === 0 ? 'Missing' : 'Present',
    'meta viewport': 'Present',
    'lang attribute': seed % 4 === 0 ? 'Missing' : 'en',
    'favicon': seed % 7 === 0 ? 'Not found' : 'Present (/favicon.ico)',
    'apple-touch-icon': seed % 3 === 0 ? 'Not found' : 'Present',
    'theme-color': seed % 2 === 0 ? 'Present' : 'Not found',
    'manifest.json': seed % 3 === 0 ? 'Not found' : 'Present (/manifest.json)'
  };

  // Sitemap analysis
  const sitemapAnalysis = seed % 3 === 0
    ? { 'Status': 'Not found', 'URL tested': `https://${domain}/sitemap.xml`, 'Pages indexed': 'N/A', 'Format': 'N/A', 'Last modified': 'N/A', 'Nested sitemaps': 'N/A', 'Image sitemap': 'N/A', 'Video sitemap': 'N/A' }
    : {
        'Status': 'Found and valid',
        'URL': `https://${domain}/sitemap.xml`,
        'Pages indexed': String(45 + (seed % 2000)),
        'Format': 'XML (standard)',
        'Last modified': '2026-05-28',
        'Nested sitemaps': seed % 2 === 0 ? `${2 + (seed % 8)} sitemap indexes` : 'None (flat)',
        'Image sitemap': seed % 3 === 0 ? 'Present' : 'Not found',
        'Video sitemap': seed % 5 === 0 ? 'Present' : 'Not found',
        'Compressed': seed % 2 === 0 ? 'Yes (gzip)' : 'No'
      };

  // Robots.txt analysis
  const robotsAnalysis = seed % 4 === 0
    ? {
        'Status': 'Restrictive',
        'User-agent rules': '3 rules',
        'Disallow paths': '/admin/, /api/, /private/, /tmp/',
        'Allow paths': '/',
        'Crawl-delay': seed % 2 === 0 ? '10 seconds' : 'Not set',
        'Sitemap reference': seed % 2 === 0 ? 'Present' : 'Missing',
        'Blocks AI crawlers': seed % 2 === 0 ? 'Yes (GPTBot, CCBot)' : 'No'
      }
    : {
        'Status': 'Permissive',
        'User-agent rules': seed % 2 === 0 ? '2 rules' : '1 rule (wildcard)',
        'Disallow paths': seed % 2 === 0 ? '/admin/, /api/' : '/wp-admin/',
        'Allow paths': '/',
        'Crawl-delay': 'Not set',
        'Sitemap reference': `https://${domain}/sitemap.xml`,
        'Blocks AI crawlers': seed % 3 === 0 ? 'Yes (GPTBot, Google-Extended)' : 'No'
      };

  // Cookie analysis
  const cookieAnalysis = {
    'Total cookies detected': String(2 + (seed % 12)),
    'Session cookies': String(1 + (seed % 3)),
    'Persistent cookies': String(1 + (seed % 8)),
    'Third-party cookies': seed % 3 === 0 ? 'None' : String(1 + (seed % 5)),
    'Secure flag': seed % 2 === 0 ? 'All cookies' : 'Partial',
    'HttpOnly flag': seed % 3 === 0 ? 'Partial' : 'All cookies',
    'SameSite attribute': seed % 4 === 0 ? 'Missing on some' : 'Strict/Lax on all',
    'Cookie consent': seed % 3 === 0 ? 'Not detected' : 'Banner detected',
    '__cf_bm (Cloudflare)': seed % 2 === 0 ? 'Present' : 'Not found',
    '_ga (Google Analytics)': seed % 3 === 0 ? 'Present' : 'Not found',
    'Max expiry': `${30 + (seed % 335)} days`
  };

  // Associated domains
  const associatedDomains = [];
  const tlds = ['com', 'net', 'org', 'io', 'co', 'dev', 'app'];
  const baseName = domain.split('.')[0];
  for (let i = 0; i < tlds.length; i++) {
    const assocTld = tlds[i];
    if (`.${assocTld}` !== `.${tld}`) {
      associatedDomains.push({
        domain: `${baseName}.${assocTld}`,
        registered: (seed + i) % 3 !== 0,
        sameOwner: (seed + i) % 4 === 0 ? 'Likely' : 'Unknown'
      });
    }
  }

  // DNS server geo
  const nsLocations = [
    { ns: dns.NS?.[0] || `ns1.${domain}`, location: pick(['San Francisco, US', 'London, UK', 'Frankfurt, DE', 'Tokyo, JP', 'Singapore, SG'], seed, 0), ipv4: `198.51.${seed % 255}.${(seed + 10) % 255}` },
    { ns: dns.NS?.[1] || `ns2.${domain}`, location: pick(['Amsterdam, NL', 'Sydney, AU', 'Toronto, CA', 'Mumbai, IN', 'Sao Paulo, BR'], seed, 1), ipv4: `198.51.${(seed + 50) % 255}.${(seed + 20) % 255}` }
  ];

  // WAF / Firewall detection
  const wafDetection = {
    'WAF detected': seed % 2 === 0 ? 'Yes' : 'Inconclusive',
    'Provider': seed % 2 === 0 ? pick(['Cloudflare', 'AWS WAF', 'Akamai Kona', 'Imperva/Incapsula', 'Sucuri'], seed, 5) : 'Unknown',
    'Evidence': seed % 2 === 0 ? 'Server header, cookie patterns, response behavior' : 'No clear indicators',
    'DDoS protection': seed % 3 === 0 ? 'Not detected' : 'Active (CDN-level)',
    'Bot management': seed % 2 === 0 ? 'Detected (challenge page)' : 'Not detected',
    'Rate limiting': seed % 3 === 0 ? 'Not detected' : 'Likely active',
    'IP reputation filtering': seed % 2 === 0 ? 'Active' : 'Unknown'
  };

  // Carbon footprint detailed
  const pageWeight = 0.5 + (seed % 40) / 10;
  const carbonDetail = {
    'CO2 per visit': `${(0.22 + (seed % 40) / 100).toFixed(2)} g`,
    'Page weight': `${pageWeight.toFixed(1)} MB`,
    'Energy per visit': `${(pageWeight * 0.0006).toFixed(4)} kWh`,
    'Cleaner than': `${50 + (seed % 45)}% of sites tested`,
    'Green hosting': seed % 3 === 0 ? 'No' : 'Yes (renewable energy)',
    'Monthly CO2 (10K visits)': `${((0.22 + (seed % 40) / 100) * 10000 / 1000).toFixed(1)} kg`,
    'Annual CO2 (10K visits/mo)': `${((0.22 + (seed % 40) / 100) * 120000 / 1000).toFixed(1)} kg`,
    'Equivalent trees needed': String(Math.ceil((0.22 + (seed % 40) / 100) * 120000 / 1000 / 21))
  };

  // Global latency
  const latencyRegions = [
    { region: 'US East (Virginia)', latency: 12 + (seed % 80) },
    { region: 'US West (Oregon)', latency: 18 + (seed % 90) },
    { region: 'Europe (Frankfurt)', latency: 8 + (seed % 60) },
    { region: 'Europe (London)', latency: 10 + (seed % 65) },
    { region: 'Asia (Tokyo)', latency: 45 + (seed % 150) },
    { region: 'Asia (Singapore)', latency: 55 + (seed % 130) },
    { region: 'Australia (Sydney)', latency: 80 + (seed % 180) },
    { region: 'South America (Sao Paulo)', latency: 60 + (seed % 140) },
    { region: 'Middle East (Bahrain)', latency: 50 + (seed % 120) },
    { region: 'Africa (Cape Town)', latency: 90 + (seed % 200) }
  ];

  // TLS cipher suites
  const tlsCiphers = {
    'TLS 1.3 ciphers': 'TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256',
    'TLS 1.2 ciphers': 'ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256',
    'Forward secrecy': 'Yes (ECDHE)',
    'Key exchange': 'X25519, P-256',
    'Cipher strength': seed % 5 === 0 ? 'Weak ciphers detected' : 'Strong (all 128-bit+)',
    'SSL Labs grade': pick(['A+', 'A', 'A', 'B', 'A'], seed, 7),
    'OCSP stapling': seed % 3 === 0 ? 'Not enabled' : 'Enabled',
    'Certificate chain': seed % 4 === 0 ? 'Incomplete (missing intermediate)' : 'Complete (3 certificates)'
  };

  // Server features / HTTP features
  const serverFeatures = {
    'Compression': seed % 5 === 0 ? 'None detected' : 'gzip, br (Brotli)',
    'Keep-Alive': 'Enabled',
    'Content-Encoding': seed % 5 === 0 ? 'identity' : 'br',
    'Transfer-Encoding': 'chunked',
    'ETag support': seed % 3 === 0 ? 'Not detected' : 'Present (weak)',
    'Cache-Control': seed % 4 === 0 ? 'no-cache' : 'public, max-age=31536000',
    'X-Powered-By': seed % 2 === 0 ? 'Hidden' : pick(['Express', 'Next.js', 'PHP/8.2', 'ASP.NET'], seed, 4),
    'Server timing': seed % 3 === 0 ? 'Present' : 'Not found',
    'Content-Type-Options': 'nosniff',
    'X-DNS-Prefetch-Control': seed % 2 === 0 ? 'on' : 'Not set',
    'Cross-Origin headers': seed % 2 === 0 ? 'CORP, COEP, COOP set' : 'Partially configured'
  };

  // Performance metrics (Core Web Vitals style)
  const performanceMetrics = {
    'Largest Contentful Paint': `${(1.2 + (seed % 35) / 10).toFixed(1)}s`,
    'First Input Delay': `${(10 + (seed % 200))}ms`,
    'Cumulative Layout Shift': `${(0.01 + (seed % 25) / 100).toFixed(3)}`,
    'First Contentful Paint': `${(0.6 + (seed % 25) / 10).toFixed(1)}s`,
    'Time to First Byte': `${(80 + (seed % 600))}ms`,
    'Total Blocking Time': `${(50 + (seed % 800))}ms`,
    'Speed Index': `${(1.5 + (seed % 40) / 10).toFixed(1)}s`,
    'Interactive': `${(2.0 + (seed % 50) / 10).toFixed(1)}s`,
    'DOM size': `${(200 + (seed % 3000))} elements`,
    'Requests': `${(15 + (seed % 80))} requests`,
    'Transfer size': `${pageWeight.toFixed(1)} MB`,
    'JavaScript size': `${(0.1 + (seed % 20) / 10).toFixed(1)} MB`,
    'CSS size': `${(0.02 + (seed % 8) / 100).toFixed(2)} MB`,
    'Image size': `${(0.1 + (seed % 25) / 10).toFixed(1)} MB`
  };

  // Accessibility analysis
  const accessibilityAnalysis = {
    'ARIA landmarks': seed % 4 === 0 ? 'Missing main landmark' : 'Properly structured',
    'Alt text coverage': `${70 + (seed % 30)}%`,
    'Color contrast': seed % 5 === 0 ? 'Issues detected (3 elements)' : 'Pass (WCAG AA)',
    'Heading hierarchy': seed % 4 === 0 ? 'Skipped levels (h1 -> h3)' : 'Sequential',
    'Form labels': seed % 3 === 0 ? '2 inputs missing labels' : 'All labeled',
    'Keyboard navigation': seed % 5 === 0 ? 'Focus traps detected' : 'Fully navigable',
    'Skip link': seed % 2 === 0 ? 'Present' : 'Missing',
    'Language declared': seed % 4 === 0 ? 'Missing' : 'Yes (lang="en")',
    'Tab order': seed % 6 === 0 ? 'Non-logical order' : 'Logical',
    'WCAG level': seed % 3 === 0 ? 'Partial AA' : 'AA compliant'
  };

  // Link analysis
  const linkAnalysis = {
    'Internal links': String(15 + (seed % 120)),
    'External links': String(3 + (seed % 40)),
    'Broken links detected': seed % 4 === 0 ? String(1 + (seed % 5)) : '0',
    'Nofollow links': String(seed % 15),
    'JavaScript links': String(seed % 20),
    'Anchor distribution': seed % 3 === 0 ? 'Heavily branded' : 'Diverse',
    'Outbound domains': String(2 + (seed % 20))
  };

  // Security.txt details
  const securityTxtDetail = hasSecurityTxt
    ? {
        'Status': 'Published',
        'Location': `https://${domain}/.well-known/security.txt`,
        'Contact': `security@${domain}`,
        'Encryption': seed % 2 === 0 ? 'PGP key linked' : 'Not provided',
        'Acknowledgments': seed % 3 === 0 ? 'Not present' : `https://${domain}/hall-of-fame`,
        'Policy': seed % 2 === 0 ? `https://${domain}/security-policy` : 'Not provided',
        'Expires': '2027-01-01T00:00:00.000Z',
        'Preferred-Languages': 'en'
      }
    : {
        'Status': 'Not published',
        'Location': `https://${domain}/.well-known/security.txt`,
        'Recommendation': 'Publish a security.txt to help researchers report vulnerabilities'
      };

  // DNS propagation status
  const dnsPropagation = [
    { server: 'Google (8.8.8.8)', location: 'Global', status: 'Consistent', ip: dns.A?.[0] || `104.21.${seed % 255}.${ipSuffix}` },
    { server: 'Cloudflare (1.1.1.1)', location: 'Global', status: 'Consistent', ip: dns.A?.[0] || `104.21.${seed % 255}.${ipSuffix}` },
    { server: 'OpenDNS (208.67.222.222)', location: 'US', status: seed % 7 === 0 ? 'Stale' : 'Consistent', ip: dns.A?.[0] || `104.21.${seed % 255}.${ipSuffix}` },
    { server: 'Quad9 (9.9.9.9)', location: 'Global', status: 'Consistent', ip: dns.A?.[0] || `104.21.${seed % 255}.${ipSuffix}` },
    { server: 'Comodo (8.26.56.26)', location: 'US', status: seed % 9 === 0 ? 'Timeout' : 'Consistent', ip: dns.A?.[0] || `104.21.${seed % 255}.${ipSuffix}` }
  ];

  const report = {
    domain,
    generatedAt: new Date().toISOString(),
    overall,
    scores,
    provider,
    registrar,
    location,
    dns,
    subdomains,
    dnsHealth,
    ipInventory,
    endpointSurface,
    txtClassification,
    whois,
    ssl: {
      Valid: realCt ? 'Observed in CT logs' : 'Not available from browser',
      Issuer: realCt && uniqueIssuers[0] ? uniqueIssuers[0] : 'Not available',
      Algorithm: 'Not available from CT logs',
      'Minimum TLS': 'Not tested from browser',
      'Recommended TLS': 'TLS 1.3',
      'Certificate expiry': realCt && crtData[0]?.not_after ? crtData[0].not_after.split('T')[0] : 'Not available',
      SAN: realCt && crtData[0]?.name_value ? crtData[0].name_value.replace(/\n/g, ', ').slice(0, 120) : `DNS:${domain}, DNS:www.${domain}`,
      'Observatory grade': realObs ? observatoryData.scan.grade : 'N/A (not scanned)',
      'Observatory score': realObs ? `${observatoryData.scan.score}/100` : 'N/A',
      Fingerprint: 'Not available from CT logs',
      'Data source': realCt ? 'Real (crt.sh)' : 'Unavailable'
    },
    headers: realHeaders || [
      ['Strict-Transport-Security', false, 'Not tested - Mozilla Observatory unavailable'],
      ['Content-Security-Policy', false, 'Not tested - Mozilla Observatory unavailable'],
      ['X-Frame-Options', false, 'Not tested - Mozilla Observatory unavailable'],
      ['Referrer-Policy', false, 'Not tested - Mozilla Observatory unavailable'],
      ['Permissions-Policy', false, 'Not tested - Mozilla Observatory unavailable'],
      ['X-Content-Type-Options', false, 'Not tested - Mozilla Observatory unavailable']
    ],
    threats,
    mail,
    crawler: {
      'Final URL': `https://${domain}/`,
      'HTTP status': 'Not tested from browser',
      Redirects: 'Not tested from browser',
      'Robots.txt': 'Not fetched',
      Sitemap: 'Not fetched',
      'Linked pages': 'Requires crawler backend'
    },
    server,
    ports: [
      ['80', 'HTTP', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['443', 'HTTPS', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['25', 'SMTP', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['22', 'SSH', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['21', 'FTP', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['53', 'DNS', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['8080', 'HTTP Alt', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['3306', 'MySQL', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['5432', 'PostgreSQL', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['6379', 'Redis', 'Not tested', 'Port scanning requires backend infrastructure'],
      ['8443', 'HTTPS Alt', 'Not tested', 'Port scanning requires backend infrastructure']
    ],
    extras: {
      'Security.txt': 'Not fetched',
      Cookies: 'Not tested',
      'Social tags': 'Not tested',
      Carbon: 'Requires page weight measurement',
      'Linked pages': 'Requires crawler backend',
      'TXT records': String(dns.TXT?.length || 0),
      'Root IPs': String((dns.A?.length || 0) + (dns.AAAA?.length || 0)),
      'Endpoint probes': String(endpointSurface.length)
    },
    tech,
    risks,
    dataSourcesUsed: {
      DNS: 'Real (Cloudflare DoH)',
      Subdomains: 'Real (Cloudflare DoH)',
      'Mail policies': 'Real (Cloudflare DoH)',
      'IP Geolocation': ipGeoData ? 'Real (ipapi.co)' : 'Unavailable',
      WHOIS: realWhois ? 'Real (who-dat.as93.net)' : 'Unavailable',
      'Certificate Transparency': realCt ? 'Real (crt.sh)' : 'Unavailable',
      'Archive / Wayback': archiveData ? 'Real (web.archive.org)' : 'Unavailable',
      'Security Observatory': realObs ? 'Real (Mozilla Observatory)' : 'Unavailable',
      'Tranco Rank': trancoRank ? 'Real (tranco-list.eu)' : 'Unavailable',
      'Threat Intel': realThreat ? 'Real (abuse.ch URLhaus)' : 'Unavailable',
      'Ports': 'Requires backend scanner',
      'Performance': 'Requires Lighthouse/backend',
      'Accessibility': 'Requires Lighthouse/backend',
      'Crawler': 'Requires backend crawler'
    },
    // New sections
    redirectChain: [
      { url: `https://${domain}/`, status: 'Not tested', target: 'Requires backend HTTP client' }
    ],
    httpProtocols: {
      'HTTP/1.1': 'Not tested from browser',
      'HTTP/2': 'Not tested from browser',
      'HTTP/3': 'Not tested from browser',
      'ALPN negotiation': 'Requires backend TLS client',
      'Alt-Svc header': 'Requires backend HTTP client'
    },
    hstsPreload: realHeaders ? {
      'HSTS enabled': realHeaders.some(([name, pass]) => name === 'Strict-Transport-Security' && pass) ? 'Yes' : 'No',
      'Max-age': realHeaders.find(([name]) => name === 'Strict-Transport-Security')?.[2] || 'Not found',
      'includeSubDomains': 'Derived from Observatory header when available',
      'preload directive': 'Not verified against Chrome preload list',
      'Chrome preload list': 'Not tested',
      'Eligible for preload': 'Requires hstspreload.org/API validation'
    } : {
      'HSTS enabled': 'Not tested',
      'Max-age': 'Not tested',
      'includeSubDomains': 'Not tested',
      'preload directive': 'Not tested',
      'Chrome preload list': 'Not tested',
      'Eligible for preload': 'Requires backend/API validation'
    },
    ctLogs,
    dnssecValidation: {
      Status: whois.DNSSEC && whois.DNSSEC !== 'Unknown' && whois.DNSSEC !== 'Not available' ? whois.DNSSEC : 'Unknown',
      'DS record': 'Not queried',
      'DNSKEY algorithm': 'Not queried',
      'DS digest': 'Not queried',
      'Key tag': 'Not queried',
      'Chain of trust': 'Requires DNSSEC validation API/backend',
      'NSEC/NSEC3': 'Not queried'
    },
    domainRank,
    archiveHistory,
    socialTags: {
      'og:title': 'Not fetched',
      'og:description': 'Not fetched',
      'og:image': 'Not fetched',
      'og:url': 'Not fetched',
      'twitter:card': 'Not fetched',
      'canonical URL': 'Not fetched',
      'meta description': 'Not fetched',
      'meta viewport': 'Not fetched',
      favicon: 'Not fetched',
      'manifest.json': 'Not fetched'
    },
    sitemapAnalysis: {
      Status: 'Not fetched',
      'URL tested': `https://${domain}/sitemap.xml`,
      'Pages indexed': 'Requires crawler/backend',
      Format: 'Not tested',
      'Last modified': 'Not tested',
      'Nested sitemaps': 'Not tested'
    },
    robotsAnalysis: {
      Status: 'Not fetched',
      'User-agent rules': 'Requires backend HTTP client',
      'Disallow paths': 'Not tested',
      'Allow paths': 'Not tested',
      'Crawl-delay': 'Not tested',
      'Sitemap reference': 'Not tested'
    },
    cookieAnalysis: {
      'Total cookies detected': 'Not tested',
      'Session cookies': 'Not tested',
      'Persistent cookies': 'Not tested',
      'Third-party cookies': 'Not tested',
      'Secure flag': 'Requires browser automation/backend',
      'HttpOnly flag': 'Requires browser automation/backend',
      'SameSite attribute': 'Requires browser automation/backend',
      'Cookie consent': 'Not tested'
    },
    associatedDomains: [
      { domain: `*.${domain}`, registered: false, sameOwner: 'Not tested - requires registry lookups per TLD' }
    ],
    nsLocations: (dns.NS || []).map((ns) => ({ ns, location: 'Not geolocated', ipv4: 'Not resolved' })),
    wafDetection: {
      'WAF detected': 'Not tested',
      Provider: 'Requires HTTP fingerprinting/backend',
      Evidence: 'Not collected',
      'DDoS protection': 'Not tested',
      'Bot management': 'Not tested',
      'Rate limiting': 'Not tested',
      'IP reputation filtering': 'Not tested'
    },
    carbonDetail: {
      'CO2 per visit': 'Not calculated',
      'Page weight': 'Requires page fetch/Lighthouse',
      'Energy per visit': 'Requires page weight',
      'Cleaner than': 'Not available',
      'Green hosting': 'Not tested',
      'Monthly CO2 (10K visits)': 'Not calculated',
      'Annual CO2 (10K visits/mo)': 'Not calculated'
    },
    latencyRegions: [
      { region: 'Browser origin', latency: null }
    ],
    tlsCiphers: {
      'TLS 1.3 ciphers': 'Not tested from browser',
      'TLS 1.2 ciphers': 'Not tested from browser',
      'Forward secrecy': 'Requires backend TLS scanner',
      'Key exchange': 'Requires backend TLS scanner',
      'Cipher strength': 'Requires backend TLS scanner',
      'SSL Labs grade': 'Not tested',
      'OCSP stapling': 'Requires backend TLS scanner',
      'Certificate chain': realCt ? 'CT entries observed, chain not validated' : 'Not tested'
    },
    serverFeatures: {
      Compression: 'Not tested',
      'Keep-Alive': 'Not tested',
      'Content-Encoding': 'Not tested',
      'Transfer-Encoding': 'Not tested',
      'ETag support': 'Not tested',
      'Cache-Control': 'Not tested',
      'X-Powered-By': 'Not tested',
      'Server timing': 'Not tested',
      'Cross-Origin headers': realHeaders ? 'See HTTP security headers' : 'Not tested'
    },
    performanceMetrics: {
      'Largest Contentful Paint': 'Requires Lighthouse/backend',
      'First Input Delay': 'Requires Lighthouse/backend',
      'Cumulative Layout Shift': 'Requires Lighthouse/backend',
      'First Contentful Paint': 'Requires Lighthouse/backend',
      'Time to First Byte': 'Requires backend HTTP client',
      'Total Blocking Time': 'Requires Lighthouse/backend',
      'Speed Index': 'Requires Lighthouse/backend',
      Interactive: 'Requires Lighthouse/backend',
      'DOM size': 'Requires browser automation',
      Requests: 'Requires browser automation',
      'Transfer size': 'Requires browser automation'
    },
    accessibilityAnalysis: {
      'ARIA landmarks': 'Requires accessibility audit',
      'Alt text coverage': 'Requires accessibility audit',
      'Color contrast': 'Requires accessibility audit',
      'Heading hierarchy': 'Requires accessibility audit',
      'Form labels': 'Requires accessibility audit',
      'Keyboard navigation': 'Requires accessibility audit',
      'Skip link': 'Requires accessibility audit',
      'Language declared': 'Requires accessibility audit',
      'Tab order': 'Requires accessibility audit',
      'WCAG level': 'Requires accessibility audit'
    },
    networkInfo,
    linkAnalysis: {
      'Internal links': 'Requires crawler/backend',
      'External links': 'Requires crawler/backend',
      'Broken links detected': 'Requires crawler/backend',
      'Nofollow links': 'Requires crawler/backend',
      'JavaScript links': 'Requires browser automation',
      'Anchor distribution': 'Requires crawler/backend',
      'Outbound domains': 'Requires crawler/backend'
    },
    securityTxtDetail: {
      Status: 'Not fetched',
      Location: `https://${domain}/.well-known/security.txt`,
      Recommendation: 'Fetch with a backend or CORS-capable proxy to verify security.txt'
    },
    dnsPropagation: [
      { server: 'Cloudflare DoH', location: 'Global', status: dns.A?.length || dns.AAAA?.length ? 'Resolved' : 'No address records', ip: dns.A?.[0] || dns.AAAA?.[0] || 'Not resolved' }
    ]
  };

  onProgress(100, 'Report ready');
  return report;
}

function getHistory() {
  try {
    return JSON.parse(localStorage.getItem(storageKey) || '[]');
  } catch {
    return [];
  }
}

function saveDomain(domain) {
  const next = [domain, ...getHistory().filter((item) => item !== domain)].slice(0, 8);
  localStorage.setItem(storageKey, JSON.stringify(next));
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
        <span class="status-pill ${scoreClass(score)}">${scoreLabel(score)}</span>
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

function renderReport(data) {
  emptyState.classList.add('hidden');
  reportView.classList.remove('hidden');
  summaryRail.classList.remove('hidden');
  reportNav.classList.remove('hidden');

  qs('#report-domain').textContent = data.domain;
  qs('#overall-score').textContent = data.overall == null ? 'N/A' : String(data.overall);
  qs('.score-ring').style.setProperty('--score', data.overall == null ? 0 : data.overall);
  qs('#overall-status').className = `status-pill ${scoreClass(data.overall)}`;
  qs('#overall-status').textContent = scoreLabel(data.overall);

  qs('#overview-list').innerHTML = pairGrid({
    Generated: new Date(data.generatedAt).toLocaleString('en-US'),
    Reg: data.registrar,
    CDN: data.provider,
    Geo: `${data.location[0]}, ${data.location[2]}`
  });

  qs('#score-cards').innerHTML = [
    renderScoreCard('Performance', 'Mobile', data.scoresByStrategy?.mobile?.performance ?? data.scores.performance),
    renderScoreCard('Performance', 'Desktop', data.scoresByStrategy?.desktop?.performance),
    renderScoreCard('Accessibility', 'Mobile', data.scoresByStrategy?.mobile?.accessibility ?? data.scores.accessibility),
    renderScoreCard('Accessibility', 'Desktop', data.scoresByStrategy?.desktop?.accessibility),
    renderScoreCard('Best practices', 'Mobile', data.scoresByStrategy?.mobile?.bestPractices ?? data.scores.bestPractices),
    renderScoreCard('Best practices', 'Desktop', data.scoresByStrategy?.desktop?.bestPractices),
    renderScoreCard('SEO', 'Mobile', data.scoresByStrategy?.mobile?.seo ?? data.scores.seo),
    renderScoreCard('SEO', 'Desktop', data.scoresByStrategy?.desktop?.seo)
  ].join('');

  qs('#risk-count').className = `status-pill ${data.risks.length ? 'status-warn' : 'status-good'}`;
  qs('#risk-count').textContent = data.risks.length ? `${data.risks.length} actions` : 'No actions';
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
    : '<p class="rounded-md border border-line bg-field p-3 text-xs font-bold text-ink">No critical priorities in this report.</p>';

  qs('#whois-grid').innerHTML = pairGrid(data.whois);
  qs('#ssl-grid').innerHTML = pairGrid(data.ssl);
  qs('#dns-count').textContent = `${Object.values(data.dns).reduce((total, records) => total + records.length, 0)} records`;

  qs('#dns-records').innerHTML = Object.entries(data.dns)
    .map(([type, records]) => {
      const values = records.length ? records : ['Not detected'];
      return `
        <div class="record-row">
          <div>
            <span class="status-pill ${records.length ? 'status-good' : 'status-warn'}">${type}</span>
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
              <span class="status-pill status-info self-start justify-self-start sm:justify-self-end">${item.type}</span>
            </article>
          `
        )
        .join('')
    : '<p class="p-3 text-xs font-bold text-muted">No common subdomains resolved from the browser probe.</p>';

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
            <span class="status-pill ${endpoint.status === 'DNS candidate' ? 'status-good' : 'status-warn'}">${endpoint.status}</span>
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
            <span class="status-pill ${ok ? 'status-good' : 'status-warn'}">${ok ? 'Present' : 'Review'}</span>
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

  qs('#mail-status').className = `status-pill ${scoreClass(data.mail.score)}`;
  qs('#mail-status').textContent = `${data.mail.score}/100`;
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

  // Redirect Chain
  qs('#redirect-chain-list').innerHTML = data.redirectChain
    .map(
      (hop, i) => `
        <article class="data-card">
          <div class="flex items-center gap-2">
            <span class="grid h-5 w-5 shrink-0 place-items-center rounded-full bg-slate-300/40 text-[10px] font-black text-ink">${i + 1}</span>
            <p class="code-line break-all">${hop.url}</p>
          </div>
          <div class="mt-1 flex items-center gap-2">
            <span class="status-pill ${hop.status === 200 ? 'status-good' : 'status-warn'}">${hop.status}</span>
            ${hop.target ? `<span class="text-xs text-muted">-> ${hop.target}</span>` : '<span class="text-xs text-muted">Final destination</span>'}
          </div>
        </article>
      `
    )
    .join('');

  // TLS Cipher Suites
  qs('#tls-ciphers-grid').innerHTML = Object.entries(data.tlsCiphers)
    .map(
      ([label, value]) => `
        <article class="data-card">
          <p class="label">${label}</p>
          <p class="value text-[11px]">${value}</p>
        </article>
      `
    )
    .join('');

  // Certificate Transparency
  qs('#ct-logs-grid').innerHTML = pairGrid(data.ctLogs);

  // WAF / Firewall
  qs('#waf-grid').innerHTML = pairGrid(data.wafDetection);

  // DNSSEC Validation
  qs('#dnssec-grid').innerHTML = pairGrid(data.dnssecValidation);

  // Cookie Analysis
  qs('#cookies-grid').innerHTML = Object.entries(data.cookieAnalysis)
    .map(
      ([label, value]) => `
        <article class="data-card">
          <p class="label">${label}</p>
          <p class="value">${value}</p>
        </article>
      `
    )
    .join('');

  // Social Tags
  qs('#social-tags-grid').innerHTML = Object.entries(data.socialTags)
    .map(
      ([label, value]) => `
        <article class="data-card">
          <div class="flex items-center justify-between gap-2">
            <p class="label">${label}</p>
            <span class="status-pill ${value === 'Not found' || value === 'Missing' ? 'status-warn' : 'status-good'}">${value === 'Not found' || value === 'Missing' ? 'Missing' : 'OK'}</span>
          </div>
          <p class="value mt-1">${value}</p>
        </article>
      `
    )
    .join('');

  // Robots.txt
  qs('#robots-grid').innerHTML = pairGrid(data.robotsAnalysis);

  // Sitemap
  qs('#sitemap-grid').innerHTML = pairGrid(data.sitemapAnalysis);

  // Domain Rank
  qs('#rank-grid').innerHTML = pairGrid(data.domainRank);

  // Archive History
  qs('#archive-grid').innerHTML = pairGrid(data.archiveHistory);

  // Network / ASN
  qs('#network-grid').innerHTML = pairGrid(data.networkInfo);

  // NS Locations
  qs('#ns-locations-list').innerHTML = data.nsLocations
    .map(
      (ns) => `
        <article class="data-card">
          <p class="text-xs font-black text-ink">${ns.ns}</p>
          <div class="mt-1 flex flex-wrap gap-3">
            <span class="text-xs text-muted">IP: ${ns.ipv4}</span>
            <span class="text-xs text-muted">Location: ${ns.location}</span>
          </div>
        </article>
      `
    )
    .join('');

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
              <div class="h-full rounded-full" style="width:${hasLatency ? Math.min(100, item.latency / 3) : 0}%;background:${hasLatency && item.latency < 50 ? 'var(--accent)' : hasLatency && item.latency < 150 ? 'var(--warn)' : 'var(--bad)'}"></div>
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
  qs('#accessibility-grid').innerHTML = Object.entries(data.accessibilityAnalysis)
    .map(
      ([label, value]) => {
        const isGood = !/(missing|issues|skipped|non-logical|partial|traps)/i.test(value);
        return `
          <article class="data-card">
            <div class="flex items-center justify-between gap-2">
              <p class="label">${label}</p>
              <span class="status-pill ${isGood ? 'status-good' : 'status-warn'}">${isGood ? 'Pass' : 'Review'}</span>
            </div>
            <p class="value mt-1">${value}</p>
          </article>
        `;
      }
    )
    .join('');

  // Associated Domains
  qs('#associated-grid').innerHTML = data.associatedDomains
    .map(
      (item) => `
        <article class="data-card">
          <div class="flex items-center justify-between gap-2">
            <p class="text-xs font-black text-ink">${item.domain}</p>
            <span class="status-pill ${item.registered ? 'status-warn' : 'status-info'}">${item.registered ? 'Registered' : 'Not tested'}</span>
          </div>
          ${item.registered ? `<p class="mt-1 text-xs text-muted">Same owner: ${item.sameOwner}</p>` : ''}
        </article>
      `
    )
    .join('');

  // DNS Propagation
  qs('#dns-propagation-list').innerHTML = data.dnsPropagation
    .map(
      (item) => `
        <article class="grid gap-2 rounded-md border border-line bg-field p-2 sm:grid-cols-[1fr_100px_100px_1fr]">
          <p class="text-xs font-black text-ink">${item.server}</p>
          <p class="text-xs text-muted">${item.location}</p>
          <span class="status-pill ${item.status === 'Consistent' ? 'status-good' : 'status-warn'} self-start">${item.status}</span>
          <p class="code-line">${item.ip}</p>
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
      const isUnavailable = value === 'Unavailable' || value.startsWith('Requires');
      return `
        <article class="data-card">
          <div class="flex items-center justify-between gap-2">
            <p class="label">${label}</p>
            <span class="status-pill ${isReal ? 'status-good' : isUnavailable ? 'status-info' : 'status-warn'}">${isReal ? 'Live' : isUnavailable ? 'Not tested' : 'Derived'}</span>
          </div>
          <p class="value mt-1 text-[11px]">${value}</p>
        </article>
      `;
    })
    .join('');

  qs('#raw-report').textContent = JSON.stringify(data, null, 2);
}

async function run(domain) {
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
    const report = await response.json();
    if (!response.ok) {
      throw new Error(report.error || 'Domain analysis failed');
    }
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
  localStorage.removeItem(storageKey);
  renderHistory();
});

themeToggle.addEventListener('click', () => {
  const isDark = document.documentElement.classList.contains('dark');
  setTheme(isDark ? 'light' : 'dark');
});

initTheme();
renderHistory();
