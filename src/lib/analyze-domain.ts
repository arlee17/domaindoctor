const dnsTypes = ['A', 'AAAA', 'NS', 'MX', 'TXT', 'SOA', 'CNAME', 'SRV', 'CAA'] as const;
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
  'blog',
  'docs',
  'help',
  'support',
  'status',
  'staging',
  'dev',
  'test',
  'portal',
  'dashboard',
  'login',
  'secure',
  'vpn',
  'remote',
  'shop',
  'store',
  'payments',
  'mta-sts'
];


type DnsType = (typeof dnsTypes)[number];
type DnsRecords = Record<DnsType, string[]>;
type TcpPortProbe = {
  port: number;
  service: string;
  status: 'Open' | 'Closed' | 'Blocked' | 'Timeout' | 'Unknown';
  note: string;
};

const emptyDns = (): DnsRecords =>
  Object.fromEntries(dnsTypes.map((type) => [type, []])) as DnsRecords;

function clamp(value: number, min: number, max: number) {
  return Math.min(Math.max(value, min), max);
}

function envNumber(value: string | undefined, fallback: number, min: number, max: number) {
  const parsed = Number.parseInt(value || '', 10);
  return Number.isFinite(parsed) ? clamp(parsed, min, max) : fallback;
}

function normalizeDomain(value: string) {
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .split('/')[0]
    .split('?')[0];
}

export function isValidDomain(domain: string) {
  return /^(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/.test(domain);
}

async function fetchJson(url: string, init: RequestInit = {}, timeout = 12000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    if (!response.ok) {
      let message = `${response.status} ${response.statusText}`;
      try {
        const body = await response.json();
        message = body?.error?.message || message;
      } catch {}
      return { __error: message };
    }
    return await response.json();
  } catch {
    return { __error: 'Request timed out or failed' };
  } finally {
    clearTimeout(id);
  }
}

function isApiError(data: unknown): data is { __error: string } {
  return Boolean(data && typeof data === 'object' && '__error' in data);
}

async function fetchText(url: string, init: RequestInit = {}, timeout = 10000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal, redirect: 'follow' });
    if (!response.ok) return null;
    return {
      text: await response.text(),
      url: response.url,
      status: response.status,
      headers: response.headers
    };
  } catch {
    return null;
  } finally {
    clearTimeout(id);
  }
}

async function queryDns(name: string, type: DnsType | 'DS' | 'DNSKEY' | 'DMARC' | 'DKIM' | 'TLSRPT' | 'MTASTS') {
  const dnsType =
    type === 'DMARC' || type === 'DKIM' || type === 'TLSRPT' || type === 'MTASTS' ? 'TXT' : type;
  const url = new URL('https://cloudflare-dns.com/dns-query');
  url.searchParams.set('name', name);
  url.searchParams.set('type', dnsType);
  const data = await fetchJson(url.toString(), { headers: { accept: 'application/dns-json' } }, 8000);
  if (isApiError(data)) return [];
  return (data?.Answer || [])
    .filter((answer: { data?: string }) => answer.data)
    .map((answer: { data: string }) => answer.data.replace(/^"|"$/g, '')) as string[];
}

async function getDnsRecords(domain: string) {
  const entries = await Promise.all(dnsTypes.map(async (type) => [type, await queryDns(domain, type)]));
  return { ...emptyDns(), ...Object.fromEntries(entries) } as DnsRecords;
}

async function discoverSubdomains(domain: string, limit = 6, includeAAAA = false) {
  const checks = subdomainPrefixes.slice(0, limit).map(async (prefix) => {
    const host = `${prefix}.${domain}`;
    const [a, aaaa, cname] = await Promise.all([
      queryDns(host, 'A'),
      includeAAAA ? queryDns(host, 'AAAA') : Promise.resolve([]),
      queryDns(host, 'CNAME')
    ]);
    const records = [...a, ...aaaa, ...cname];
    return records.length ? { host, records, type: cname.length ? 'CNAME' : aaaa.length ? 'AAAA' : 'A' } : null;
  });
  return (await Promise.all(checks)).filter(Boolean);
}

async function getMailPolicies(domain: string, dns: DnsRecords, dkimSelectors = ['default', 'google']) {
  const txt = dns.TXT || [];
  const dkimChecks = dkimSelectors.map((selector) => queryDns(`${selector}._domainkey.${domain}`, 'DKIM'));
  const [dmarc, mtaSts, tlsRpt, ...dkimResults] = await Promise.all([
    queryDns(`_dmarc.${domain}`, 'DMARC'),
    queryDns(`_mta-sts.${domain}`, 'MTASTS'),
    queryDns(`_smtp._tls.${domain}`, 'TLSRPT'),
    ...dkimChecks
  ]);
  const spf = txt.find((record) => record.includes('v=spf1')) || 'Not found';
  const dkimRecords = dkimResults.flat().filter((record) => record.includes('v=DKIM1'));
  const dmarcRecord = dmarc.find((record) => record.includes('v=DMARC1')) || 'Not found';
  const mtaStsRecord = mtaSts.find((record) => record.includes('v=STSv1')) || 'Not found';
  const tlsRptRecord = tlsRpt.find((record) => record.includes('v=TLSRPTv1')) || 'Not found';
  const hasRejectDmarc = /p\s*=\s*(reject|quarantine)/i.test(dmarcRecord);
  const score = clamp(
    (spf !== 'Not found' ? 25 : 0) +
      (dkimRecords.length ? 25 : 0) +
      (dmarcRecord !== 'Not found' ? 20 : 0) +
      (hasRejectDmarc ? 20 : 0) +
      (mtaStsRecord !== 'Not found' ? 5 : 0) +
      (tlsRptRecord !== 'Not found' ? 5 : 0),
    0,
    100
  );

  return {
    score,
    SPF: spf,
    DKIM: dkimRecords.length ? `${dkimRecords.length} selector(s) published` : 'Not found',
    DMARC: dmarcRecord,
    MX: dns.MX?.join(', ') || 'Not found',
    MTA_STS: mtaStsRecord,
    TLS_RPT: tlsRptRecord
  };
}

async function getRdap(domain: string) {
  const data = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {}, 10000);
  return isApiError(data) ? null : data;
}

async function getIpGeo(ip: string | null) {
  if (!ip) return null;
  const data = await fetchJson(`https://ipapi.co/${ip}/json/`, {}, 8000);
  return isApiError(data) ? null : data;
}

async function getCrtSh(domain: string) {
  const data = await fetchJson(`https://crt.sh/?q=%25.${domain}&output=json`, {}, 12000);
  if (isApiError(data)) return [];
  return Array.isArray(data) ? data.slice(0, 100) : [];
}

async function getArchiveData(domain: string) {
  const [available, cdxCount, first] = await Promise.all([
    fetchJson(`https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`, {}, 10000),
    fetchText(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&limit=0&showNumPages=true`,
      {},
      10000
    ),
    fetchJson(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&limit=1&fl=timestamp&filter=statuscode:200`,
      {},
      10000
    )
  ]);
  const firstClean = isApiError(first) ? null : first;
  return {
    available: isApiError(available) ? null : available,
    totalSnapshots: cdxCount?.text ? Number.parseInt(cdxCount.text, 10) : null,
    firstTimestamp: Array.isArray(firstClean) && firstClean[1]?.[0] ? firstClean[1][0] : null
  };
}

async function getUrlhaus(domain: string) {
  const data = await fetchJson(
    'https://urlhaus-api.abuse.ch/v1/host/',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `host=${encodeURIComponent(domain)}`
    },
    10000
  );
  return isApiError(data) ? null : data;
}

async function getObservatory(domain: string) {
  const scan = await fetchJson(
    `https://http-observatory.security.mozilla.org/api/v1/analyze?host=${encodeURIComponent(domain)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'hidden=true&rescan=false'
    },
    12000
  );
  if (isApiError(scan) || !scan?.scan_id) return { scan: isApiError(scan) ? null : scan, tests: null };
  const tests = await fetchJson(
    `https://http-observatory.security.mozilla.org/api/v1/getScanResults?scan=${scan.scan_id}`,
    {},
    10000
  );
  return { scan, tests: isApiError(tests) ? null : tests };
}

function pageSpeedTimeout(env: Record<string, string | undefined>) {
  return envNumber(env.PAGESPEED_TIMEOUT_MS, 70000, 20000, 85000);
}

async function getPageSpeed(
  domain: string,
  strategy: 'mobile' | 'desktop',
  apiKey?: string,
  options: { allowLive?: boolean; timeoutMs?: number } = {}
) {
  if (!apiKey) {
    return {
      error: 'PAGESPEED_API_KEY is not configured. Lighthouse requires a Google PageSpeed API key to avoid the anonymous shared quota.',
      strategy,
      skipped: true
    };
  }

  const url = new URL('https://www.googleapis.com/pagespeedonline/v5/runPagespeed');
  url.searchParams.set('url', `https://${domain}/`);
  url.searchParams.set('strategy', strategy);
  ['PERFORMANCE', 'ACCESSIBILITY', 'BEST_PRACTICES', 'SEO'].forEach((category) => {
    url.searchParams.append('category', category);
  });
  url.searchParams.set('key', apiKey);
  url.searchParams.set(
    'fields',
    'lighthouseResult(categories,audits),loadingExperience(metrics),originLoadingExperience(metrics)'
  );

  const cacheKey = new Request(`https://domaindoctor.cache/pagespeed/${strategy}/${domain}`);
  const workerCaches = (globalThis as typeof globalThis & { caches?: { default?: Cache } }).caches;
  const cache = workerCaches?.default || null;
  const cached = await cache?.match(cacheKey).catch(() => null);
  if (cached) {
    try {
      return { data: await cached.json(), strategy, cached: true };
    } catch {}
  }

  if (options.allowLive === false) {
    return {
      error: 'Skipped live desktop audit to keep the Worker request under the timeout budget. Set PAGESPEED_RUN_DESKTOP=true to run it live.',
      strategy,
      skipped: true
    };
  }

  const controller = new AbortController();
  const timeoutMs = options.timeoutMs || 70000;
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url.toString(), {
      signal: controller.signal,
      headers: {
        accept: 'application/json'
      }
    });
    if (!response.ok) {
      let message = `${response.status} ${response.statusText}`;
      try {
        const body = await response.json();
        message = body?.error?.message || message;
      } catch {}
      return { error: message, strategy };
    }

    const data = await response.json();
    await cache
      ?.put(
        cacheKey,
        new Response(JSON.stringify(data), {
          headers: {
            'content-type': 'application/json',
            'cache-control': 'public, max-age=21600'
          }
        })
      )
      .catch(() => undefined);
    return { data, strategy, cached: false };
  } catch (error) {
    const message =
      error instanceof Error
        ? error.name === 'AbortError'
          ? `PageSpeed ${strategy} audit exceeded ${Math.round(timeoutMs / 1000)}s timeout budget`
          : `${error.name}: ${error.message}`
        : 'PageSpeed request failed';
    return { error: message, strategy };
  } finally {
    clearTimeout(id);
  }
}

async function getHttpSurface(domain: string) {
  const startedAt = Date.now();
  const response = await fetchText(`https://${domain}/`, {}, 12000);
  if (!response) return null;
  const headers = Object.fromEntries(response.headers.entries());
  const html = response.text.slice(0, 500000);
  const bytes = new TextEncoder().encode(response.text).length;
  return { ...response, headers, html, durationMs: Date.now() - startedAt, bytes };
}

async function getTrancoRank(domain: string) {
  const data = await fetchJson(`https://tranco-list.eu/api/ranks/domain/${encodeURIComponent(domain)}`, {}, 10000);
  if (isApiError(data)) return null;
  return data?.ranks?.[0]?.rank || null;
}

async function getSslLabs(domain: string) {
  const data = await fetchJson(
    `https://api.ssllabs.com/api/v3/analyze?host=${encodeURIComponent(domain)}&publish=off&all=done&fromCache=on&maxAge=24`,
    {},
    14000
  );
  return isApiError(data) ? null : data;
}

const defaultTcpPorts = [
  [80, 'HTTP'],
  [443, 'HTTPS'],
  [22, 'SSH'],
  [21, 'FTP'],
  [3306, 'MySQL'],
  [5432, 'PostgreSQL'],
  [6379, 'Redis'],
  [8080, 'HTTP alternate'],
  [8443, 'HTTPS alternate']
] as const;

function parsePortList(value: string | undefined, limit: number) {
  const selected = value
    ? value
        .split(',')
        .map((port) => Number.parseInt(port.trim(), 10))
        .filter((port) => Number.isInteger(port) && port > 0 && port <= 65535 && port !== 25)
    : defaultTcpPorts.map(([port]) => port);
  return [...new Set(selected)].slice(0, limit);
}

function portService(port: number) {
  return defaultTcpPorts.find(([knownPort]) => knownPort === port)?.[1] || 'TCP';
}

async function probeTcpPort(domain: string, port: number, timeoutMs: number): Promise<TcpPortProbe> {
  let socket: { opened: Promise<unknown>; close: () => Promise<void> } | null = null;
  try {
    const { connect } = await import('cloudflare:sockets');
    socket = connect(
      { hostname: domain, port },
      { secureTransport: port === 443 || port === 8443 ? 'on' : 'off' }
    );
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), timeoutMs))
    ]);
    await socket.close().catch(() => undefined);
    return {
      port,
      service: portService(port),
      status: 'Open',
      note: 'TCP connection opened from a Cloudflare Worker'
    };
  } catch (error) {
    await socket?.close().catch(() => undefined);
    const message = error instanceof Error ? error.message : String(error || '');
    const isBlocked = /disallowed|prohibited|cloudflare|loop|proxy request failed/i.test(message);
    const isTimeout = /timeout/i.test(message);
    return {
      port,
      service: portService(port),
      status: isBlocked ? 'Blocked' : isTimeout ? 'Timeout' : 'Closed',
      note: isBlocked
        ? 'Blocked by Workers TCP socket policy or target network'
        : isTimeout
          ? `No TCP response within ${timeoutMs}ms`
          : `TCP connect failed${message ? `: ${message}` : ''}`
    };
  }
}

async function scanTcpPorts(domain: string, env: Record<string, string | undefined>) {
  const enabled = env.WORKER_TCP_SCAN === 'true';
  const limit = envNumber(env.TCP_SCAN_LIMIT, 6, 0, 12);
  const timeoutMs = envNumber(env.TCP_SCAN_TIMEOUT_MS, 1200, 300, 5000);
  const ports = parsePortList(env.TCP_SCAN_PORTS, limit);

  if (!enabled || ports.length === 0) {
    return {
      enabled,
      timeoutMs,
      ports,
      results: [] as TcpPortProbe[]
    };
  }

  const results: TcpPortProbe[] = [];
  for (const port of ports) {
    results.push(await probeTcpPort(domain, port, timeoutMs));
  }
  return { enabled, timeoutMs, ports, results };
}

async function getRobots(domain: string) {
  return fetchText(`https://${domain}/robots.txt`, {}, 8000);
}

async function getSitemap(domain: string) {
  return fetchText(`https://${domain}/sitemap.xml`, {}, 10000);
}

async function getSecurityTxt(domain: string) {
  return fetchText(`https://${domain}/.well-known/security.txt`, {}, 8000);
}

function parseRobots(text = '') {
  const lines = text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));
  const disallow = lines.filter((line) => /^disallow:/i.test(line));
  const allow = lines.filter((line) => /^allow:/i.test(line));
  const sitemaps = lines.filter((line) => /^sitemap:/i.test(line));
  const agents = lines.filter((line) => /^user-agent:/i.test(line));
  const aiCrawlerRules = /gptbot|google-extended|ccbot|claudebot|anthropic-ai|perplexitybot/i.test(text);
  return { lines, disallow, allow, sitemaps, agents, aiCrawlerRules };
}

function parseSitemap(text = '') {
  const urls = text.match(/<url>/gi) || [];
  const sitemaps = text.match(/<sitemap>/gi) || [];
  const lastmods = text.match(/<lastmod>/gi) || [];
  return {
    urls: urls.length,
    sitemaps: sitemaps.length,
    lastmods: lastmods.length,
    compressed: false,
    format: text.includes('<sitemapindex') ? 'XML sitemap index' : text.includes('<urlset') ? 'XML urlset' : 'Unknown'
  };
}

function formatValue(value: unknown): string {
  if (value == null) return 'Not available';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : 'Not available';
  if (Array.isArray(value)) return value.length ? value.map(formatValue).join(', ') : 'None';
  if (isApiError(value)) return `Unavailable: ${value.__error}`;
  if (typeof value === 'object') return JSON.stringify(value);
  const text = String(value).trim();
  return text && text !== 'undefined' && text !== 'null' ? text : 'Not available';
}

function pair(data: Record<string, unknown>) {
  return Object.fromEntries(Object.entries(data).map(([key, value]) => [key, formatValue(value)]));
}

function getMeta(html: string, name: string) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const patterns = [
    new RegExp(`<meta[^>]+(?:name|property)=["']${escaped}["'][^>]+content=["']([^"']+)["']`, 'i'),
    new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:name|property)=["']${escaped}["']`, 'i')
  ];
  return patterns.map((pattern) => html.match(pattern)?.[1]).find(Boolean) || 'Not found';
}

function hasTag(html: string, pattern: RegExp) {
  return pattern.test(html) ? 'Present' : 'Not found';
}

function lighthouseScores(psi: any) {
  const categories = psi?.data?.lighthouseResult?.categories || psi?.lighthouseResult?.categories || {};
  return {
    performance: typeof categories.performance?.score === 'number' ? Math.round(categories.performance.score * 100) : null,
    accessibility: typeof categories.accessibility?.score === 'number' ? Math.round(categories.accessibility.score * 100) : null,
    bestPractices: typeof categories['best-practices']?.score === 'number' ? Math.round(categories['best-practices'].score * 100) : null,
    seo: typeof categories.seo?.score === 'number' ? Math.round(categories.seo.score * 100) : null
  };
}

function scoreBreakdown(mobile: any, desktop: any) {
  return {
    mobile: lighthouseScores(mobile),
    desktop: lighthouseScores(desktop)
  };
}

function auditValue(psi: any, id: string) {
  const audit = psi?.data?.lighthouseResult?.audits?.[id] || psi?.lighthouseResult?.audits?.[id];
  return audit?.displayValue || audit?.scoreDisplayMode || 'Not available';
}

function auditNumeric(psi: any, id: string) {
  const audit = psi?.data?.lighthouseResult?.audits?.[id] || psi?.lighthouseResult?.audits?.[id];
  return typeof audit?.numericValue === 'number' ? audit.numericValue : null;
}

function cruxMetric(psi: any, metric: string) {
  const source = psi?.data || psi;
  const field = source?.loadingExperience?.metrics?.[metric] || source?.originLoadingExperience?.metrics?.[metric];
  if (!field) return null;
  if (typeof field.percentile === 'number') return `${field.percentile}${metric.includes('CLS') ? '' : ' ms'} (${field.category || 'field data'})`;
  return field.category || null;
}

function statusFromHeader(headers: Record<string, string>, header: string) {
  const value = headers[header.toLowerCase()];
  return [Boolean(value), value || 'Not found'] as const;
}

function dnsHealth(dns: DnsRecords, subdomains: any[], rdap: any) {
  const hasSpf = dns.TXT.some((record) => record.includes('v=spf1'));
  return pair({
    'A records': dns.A.length,
    'AAAA records': dns.AAAA.length,
    'Name servers': dns.NS.length,
    'Mail exchangers': dns.MX.length,
    'TXT records': dns.TXT.length,
    'CAA policy': dns.CAA.length ? `${dns.CAA.length} record(s)` : 'Not published',
    'SPF at root': hasSpf ? 'Published' : 'Not found',
    DNSSEC: rdap?.secureDNS?.delegationSigned === true ? 'signedDelegation' : rdap?.secureDNS ? 'unsigned' : 'Unknown',
    'Resolved subdomains': subdomains.length,
    'Zone posture': dns.NS.length >= 2 && dns.A.length + dns.AAAA.length > 0 ? 'Operational' : 'Needs review'
  });
}

function hasMeaningfulMeta(value: string) {
  return value !== 'Not found' && value.trim().length > 20;
}

function countMatches(html: string, pattern: RegExp) {
  return (html.match(pattern) || []).length;
}

function htmlQualitySignals(html: string, headers: Record<string, string>) {
  const images = countMatches(html, /<img\b/gi);
  const imagesWithAlt = countMatches(html, /<img\b(?=[^>]*\salt=)/gi);
  const inputs = countMatches(html, /<(input|select|textarea)\b/gi);
  const labelledInputs = countMatches(html, /<(input|select|textarea)\b(?=[^>]*(aria-label|aria-labelledby|id=))/gi);
  const headings = countMatches(html, /<h[1-6]\b/gi);
  const h1 = countMatches(html, /<h1\b/gi);
  const hasLang = /<html\b[^>]*\slang=["'][^"']+["']/i.test(html);
  const hasMain = /<(main|[^>]+role=["']main["'])/i.test(html);
  const title = html.match(/<title>([^<]+)<\/title>/i)?.[1]?.trim() || '';
  const metaDescription = getMeta(html, 'description');
  const canonical = html.match(/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i)?.[1] || '';
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const robotsMeta = getMeta(html, 'robots');
  const robotsMetaBad = /noindex|nofollow/i.test(robotsMeta);
  const structuredData = countMatches(html, /<script[^>]+type=["']application\/ld\+json["']/gi);
  const hreflang = countMatches(html, /<link[^>]+rel=["']alternate["'][^>]+hreflang=/gi);
  const links = countMatches(html, /<a\b[^>]+href=/gi);
  const externalLinks = countMatches(html, /href=["']https?:\/\//gi);
  const relativeLinks = countMatches(html, /href=["'](\/|#|\?)/gi);
  const scripts = countMatches(html, /<script\b/gi);
  const asyncScripts = countMatches(html, /<script\b(?=[^>]*(async|defer))/gi);
  const stylesheets = countMatches(html, /<link[^>]+rel=["']stylesheet["']/gi);
  const preloads = countMatches(html, /<link[^>]+rel=["']preload["']/gi);
  const preconnects = countMatches(html, /<link[^>]+rel=["']preconnect["']/gi);
  const lazyImages = countMatches(html, /<img\b(?=[^>]*loading=["']lazy["'])/gi);
  const forms = countMatches(html, /<form\b/gi);
  const mixedContent = /http:\/\/(?!localhost|127\.0\.0\.1)/i.test(html);
  const hasHsts = Boolean(headers['strict-transport-security']);
  const hasCsp = Boolean(headers['content-security-policy']);
  const hasFrame = Boolean(headers['x-frame-options'] || headers['frame-options']);
  const hasReferrer = Boolean(headers['referrer-policy']);
  const hasContentTypeOptions = Boolean(headers['x-content-type-options']);
  const hasPermissionsPolicy = Boolean(headers['permissions-policy']);
  const altCoverage = images ? Math.round((imagesWithAlt / images) * 100) : 100;
  const labelCoverage = inputs ? Math.round((labelledInputs / inputs) * 100) : 100;

  return {
    images,
    imagesWithAlt,
    inputs,
    labelledInputs,
    headings,
    h1,
    hasLang,
    hasMain,
    title,
    metaDescription,
    canonical,
    viewport,
    robotsMeta,
    robotsMetaBad,
    structuredData,
    hreflang,
    links,
    externalLinks,
    relativeLinks,
    scripts,
    asyncScripts,
    stylesheets,
    preloads,
    preconnects,
    lazyImages,
    forms,
    mixedContent,
    hasHsts,
    hasCsp,
    hasFrame,
    hasReferrer,
    hasContentTypeOptions,
    hasPermissionsPolicy,
    altCoverage,
    labelCoverage
  };
}

function backendQualityScores(html: string, headers: Record<string, string>, http: any, signals = htmlQualitySignals(html, headers)) {
  if (!html && !http) {
    return {
      accessibility: null,
      bestPractices: null,
      seo: null
    };
  }

  const accessibility = clamp(
    35 +
      (signals.hasLang ? 12 : 0) +
      (signals.hasMain ? 10 : 0) +
      (signals.headings ? 8 : 0) +
      (signals.altCoverage >= 80 ? 18 : signals.altCoverage >= 50 ? 9 : 0) +
      (signals.labelCoverage >= 80 ? 15 : 5) +
      (signals.viewport ? 7 : 0) +
      (html ? 5 : 0),
    0,
    100
  );

  const bestPractices = clamp(
    30 +
      (http?.status && http.status < 400 ? 10 : 0) +
      (signals.hasHsts ? 12 : 0) +
      (signals.hasCsp ? 12 : 0) +
      (signals.hasFrame ? 8 : 0) +
      (signals.hasReferrer ? 8 : 0) +
      (signals.hasContentTypeOptions ? 8 : 0) +
      (!signals.mixedContent ? 12 : 0) +
      (headers['server'] && !headers['x-powered-by'] ? 5 : 0),
    0,
    100
  );

  const seo = clamp(
    25 +
      (signals.title.length >= 8 ? 15 : 0) +
      (hasMeaningfulMeta(signals.metaDescription) ? 18 : 0) +
      (signals.canonical ? 10 : 0) +
      (signals.viewport ? 10 : 0) +
      (!signals.robotsMetaBad ? 10 : 0) +
      (signals.structuredData ? 8 : 0) +
      (signals.altCoverage >= 70 ? 10 : 4) +
      (signals.links > 0 ? 4 : 0),
    0,
    100
  );

  return { accessibility, bestPractices, seo };
}

export async function analyzeDomain(input: string, env: Record<string, string | undefined> = {}) {
  const domain = normalizeDomain(input);
  if (!isValidDomain(domain)) {
    throw new Error('Invalid domain');
  }

  const pageSpeedTimeoutMs = pageSpeedTimeout(env);
  const runDesktopPageSpeed = env.PAGESPEED_RUN_DESKTOP === 'true';
  const analysisDepth = env.DOMAIN_ANALYSIS_DEPTH === 'full' ? 'full' : 'balanced';
  const subdomainProbeLimit = envNumber(env.SUBDOMAIN_PROBE_LIMIT, analysisDepth === 'full' ? 20 : 6, 0, subdomainPrefixes.length);
  const includeSubdomainAAAA = env.SUBDOMAIN_PROBE_AAAA === 'true' || analysisDepth === 'full';
  const dkimSelectors = (env.DKIM_SELECTORS || 'default,google')
    .split(',')
    .map((selector) => selector.trim())
    .filter(Boolean)
    .slice(0, analysisDepth === 'full' ? 6 : 2);
  const dns = await getDnsRecords(domain);
  const primaryIp = dns.A[0] || null;
  const [psiMobile, psiDesktop] = await Promise.all([
    getPageSpeed(domain, 'mobile', env.PAGESPEED_API_KEY, { timeoutMs: pageSpeedTimeoutMs }),
    getPageSpeed(domain, 'desktop', env.PAGESPEED_API_KEY, {
      allowLive: runDesktopPageSpeed,
      timeoutMs: pageSpeedTimeoutMs
    })
  ]);
  const [
    subdomains,
    rdap,
    geo,
    ct,
    archive,
    urlhaus,
    observatory,
    http,
    trancoRank,
    sslLabs,
    robots,
    sitemap,
    securityTxt,
    tcpScan,
    dsRecords,
    dnskeyRecords
  ] = await Promise.all([
    discoverSubdomains(domain, subdomainProbeLimit, includeSubdomainAAAA),
    getRdap(domain),
    getIpGeo(primaryIp),
    getCrtSh(domain),
    analysisDepth === 'full' ? getArchiveData(domain) : Promise.resolve(null),
    getUrlhaus(domain),
    analysisDepth === 'full' ? getObservatory(domain) : Promise.resolve({ scan: null, tests: null }),
    getHttpSurface(domain),
    getTrancoRank(domain),
    getSslLabs(domain),
    getRobots(domain),
    getSitemap(domain),
    getSecurityTxt(domain),
    scanTcpPorts(domain, env),
    queryDns(domain, 'DS'),
    queryDns(domain, 'DNSKEY')
  ]);
  const mail = await getMailPolicies(domain, dns, dkimSelectors);
  const robotsParsed = parseRobots(robots?.text || '');
  const sitemapParsed = parseSitemap(sitemap?.text || '');
  const psi = psiMobile?.data?.lighthouseResult ? psiMobile : psiDesktop?.data?.lighthouseResult ? psiDesktop : null;
  const pageSpeedErrors = [psiMobile, psiDesktop]
    .filter((result) => result?.error)
    .map((result) => `${result.strategy}: ${result.error}`);
  const pageWeightBytes = auditNumeric(psi, 'total-byte-weight') || http?.bytes || null;
  const pageWeightMb = pageWeightBytes ? pageWeightBytes / 1024 / 1024 : null;
  const co2PerVisit = pageWeightMb ? pageWeightMb * 0.081 : null;
  const sslEndpoint = sslLabs?.endpoints?.[0];
  const sslDetails = sslEndpoint?.details;
  const scores = lighthouseScores(psi);
  if (scores.performance == null && http?.durationMs) {
    scores.performance = clamp(Math.round(100 - http.durationMs / 35 - (http.bytes || 0) / 60000), 20, 90);
  }
  const headers = http?.headers || {};
  const html = http?.html || '';
  const signals = htmlQualitySignals(html, headers);
  const fallbackScores = backendQualityScores(html, headers, http, signals);
  if (scores.accessibility == null) scores.accessibility = fallbackScores.accessibility;
  if (scores.bestPractices == null) scores.bestPractices = fallbackScores.bestPractices;
  if (scores.seo == null) scores.seo = fallbackScores.seo;
  const scoresByStrategy = scoreBreakdown(psiMobile, psiDesktop);
  const availableScores = [scores.performance, scores.accessibility, scores.bestPractices, scores.seo, mail.score].filter(
    (score): score is number => typeof score === 'number'
  );
  const overall = availableScores.length ? Math.round(availableScores.reduce((sum, score) => sum + score, 0) / availableScores.length) : null;
  const issuerNames = [...new Set(ct.map((entry: any) => entry.issuer_name).filter(Boolean))].slice(0, 5);
  const certNames = [...new Set(ct.flatMap((entry: any) => String(entry.name_value || '').split('\n')).filter(Boolean))].slice(0, 80);
  const rootIps = [...new Set([...dns.A, ...dns.AAAA, ...subdomains.flatMap((item: any) => item.records)])].slice(0, 30);
  const observatoryTests = observatory?.tests;

  const whois = pair({
    Registrar: rdap?.entities?.find((entity: any) => entity.roles?.includes('registrar'))?.vcardArray?.[1]?.find((row: any[]) => row[0] === 'fn')?.[3],
    Created: rdap?.events?.find((event: any) => event.eventAction === 'registration')?.eventDate,
    Updated: rdap?.events?.find((event: any) => event.eventAction === 'last changed')?.eventDate,
    Expires: rdap?.events?.find((event: any) => event.eventAction === 'expiration')?.eventDate,
    Status: rdap?.status?.join(', '),
    DNSSEC: rdap?.secureDNS?.delegationSigned === true ? 'signedDelegation' : rdap?.secureDNS ? 'unsigned' : 'Unknown',
    TLD: `.${domain.split('.').at(-1)}`,
    'Name servers': dns.NS.join(', ') || 'Not available',
    'Data source': rdap ? 'Real (RDAP)' : 'Unavailable'
  });

  const server = pair({
    ISP: geo?.org,
    City: geo?.city,
    Country: geo?.country_name,
    'Country code': geo?.country_code,
    Timezone: geo?.timezone,
    IPv4: primaryIp,
    ASN: geo?.asn,
    Network: geo?.network,
    Server: headers.server || 'Not exposed',
    CDN: headers['cf-ray'] ? 'Cloudflare' : headers['x-served-by'] ? 'Fastly-like edge' : 'Not detected',
    'Data source': geo ? 'Real (ipapi.co + HTTP headers)' : 'HTTP/DNS only'
  });

  const report = {
    domain,
    generatedAt: new Date().toISOString(),
    overall,
    scores,
    scoresByStrategy,
    primaryScoreStrategy: psi?.strategy || 'fallback',
    provider: server.CDN,
    registrar: whois.Registrar,
    location: [server.City, server.Country, server['Country code'], server.Timezone],
    dns,
    subdomains,
    dnsHealth: dnsHealth(dns, subdomains, rdap),
    ipInventory: rootIps,
    endpointSurface: [
      { label: 'Website', url: `https://${domain}/`, status: http ? 'Fetched by backend' : 'Fetch failed' },
      ...subdomains.map((item: any) => ({ label: item.host.split('.')[0], url: `https://${item.host}/`, status: 'DNS candidate' }))
    ],
    txtClassification: pair({
      SPF: dns.TXT.filter((record) => record.includes('v=spf1')).length,
      DKIM: dns.TXT.filter((record) => record.includes('v=DKIM1')).length,
      DMARC: dns.TXT.filter((record) => record.includes('v=DMARC1')).length,
      Verification: dns.TXT.filter((record) => /verification|google-site|MS=/i.test(record)).length,
      Other: dns.TXT.length
    }),
    whois,
    ssl: pair({
      Valid: ct.length ? 'Observed in CT logs' : 'Not available',
      Issuer: issuerNames.join(', ') || 'Not available',
      Algorithm: sslDetails?.key?.alg || 'Not available',
      'Minimum TLS': sslDetails?.protocols?.at(-1)?.name || 'Not available',
      'Recommended TLS': sslDetails?.protocols?.some((protocol: any) => protocol.name === 'TLS 1.3') ? 'TLS 1.3 supported' : 'TLS 1.3 not observed',
      'Certificate expiry': ct[0]?.not_after || 'Not available',
      SAN: certNames.slice(0, 12).join(', ') || `DNS:${domain}`,
      'Observatory grade': observatory?.scan?.grade,
      'Observatory score': typeof observatory?.scan?.score === 'number' ? `${observatory.scan.score}/100` : 'N/A',
      Fingerprint: sslDetails?.cert?.sha256Hash || 'Not available',
      'SSL Labs grade': sslEndpoint?.grade,
      'Data source': sslLabs ? 'Real (SSL Labs cached + crt.sh)' : ct.length ? 'Real (crt.sh)' : 'Unavailable'
    }),
    headers: [
      ['Strict-Transport-Security', ...statusFromHeader(headers, 'strict-transport-security')],
      ['Content-Security-Policy', ...statusFromHeader(headers, 'content-security-policy')],
      ['X-Frame-Options', ...statusFromHeader(headers, 'x-frame-options')],
      ['Referrer-Policy', ...statusFromHeader(headers, 'referrer-policy')],
      ['Permissions-Policy', ...statusFromHeader(headers, 'permissions-policy')],
      ['X-Content-Type-Options', ...statusFromHeader(headers, 'x-content-type-options')],
      ['Cross-Origin-Opener-Policy', ...statusFromHeader(headers, 'cross-origin-opener-policy')]
    ],
    threats: pair({
      'URLhaus status': urlhaus?.query_status === 'no_results' ? 'Clean' : urlhaus?.query_status || 'Unavailable',
      'Malware URLs': urlhaus?.urls_online ?? 'Not available',
      'Blocklist source': urlhaus ? 'abuse.ch URLhaus (real)' : 'Unavailable',
      Phishing: 'Not tested',
      Firewall: headers['cf-ray'] ? 'Cloudflare edge detected' : 'Not detected'
    }),
    mail,
    crawler: pair({
      'Final URL': http?.url || `https://${domain}/`,
      'HTTP status': http?.status,
      Redirects: 'Followed by fetch, full chain unavailable in Workers',
      'Robots.txt': 'See crawl section',
      Sitemap: 'See crawl section',
      'Linked pages': html ? (html.match(/<a\s/gi) || []).length : 'Not available'
    }),
    server,
    ports: tcpScan.results.length
      ? tcpScan.results.map((result) => [String(result.port), result.service, result.status, result.note])
      : [
          ['TCP scan', 'Worker', tcpScan.enabled ? 'No ports configured' : 'Disabled', 'Set WORKER_TCP_SCAN=true and TCP_SCAN_PORTS to enable lightweight TCP probing'],
          ['53', 'DNS', dns.NS.length ? 'NS records found' : 'No NS records', 'DNS records only, not a TCP port scan']
        ],
    extras: pair({
      'Security.txt': 'See Security.txt section',
      Cookies: 'See Cookies section',
      'Social tags': 'See Social / Meta section',
      Carbon: 'Requires page weight model',
      'Linked pages': html ? (html.match(/<a\s/gi) || []).length : 'Not available',
      'TXT records': dns.TXT.length,
      'Root IPs': dns.A.length + dns.AAAA.length,
      'Endpoint probes': subdomains.length + 1
    }),
    tech: pair({
      CDN: server.CDN,
      Runtime: headers['x-powered-by'] || 'Not exposed',
      Framework: headers['x-nextjs-cache'] ? 'Next.js signal' : html.includes('astro-island') ? 'Astro signal' : 'Not detected',
      Analytics: /gtag|google-analytics|plausible|matomo/i.test(html) ? 'Analytics signal detected' : 'Not detected',
      'Image CDN': /image|cdn/i.test(headers['server'] || '') ? 'Possible' : 'Not detected',
      'WAF mode': headers['cf-ray'] ? 'Cloudflare edge detected' : 'Not detected'
    }),
    risks: [
      !headers['strict-transport-security'] && { level: 'High', title: 'HSTS header missing', detail: 'Set Strict-Transport-Security for production HTTPS domains.' },
      mail.score < 70 && { level: 'Medium', title: 'Mail authentication is incomplete', detail: 'Review SPF, DKIM, DMARC, MTA-STS, and TLS-RPT records.' },
      psi == null && {
        level: env.PAGESPEED_API_KEY ? 'High' : 'Medium',
        title: env.PAGESPEED_API_KEY ? 'Lighthouse/PageSpeed data unavailable' : 'PageSpeed API key not configured',
        detail: pageSpeedErrors.join(' | ') || 'Set PAGESPEED_API_KEY in Cloudflare to run real Lighthouse audits.'
      }
    ].filter(Boolean),
    dataSourcesUsed: {
      'Analysis depth': analysisDepth,
      'Subdomain probe limit': String(subdomainProbeLimit),
      'Subdomain AAAA probes': includeSubdomainAAAA ? 'Enabled' : 'Disabled',
      'DKIM selectors checked': dkimSelectors.join(', ') || 'None',
      'TCP port scan': tcpScan.enabled ? `Enabled (${tcpScan.results.length} port(s), ${tcpScan.timeoutMs}ms timeout)` : 'Disabled',
      DNS: 'Real (Cloudflare DoH)',
      Subdomains: 'Real (Cloudflare DoH)',
      'Mail policies': 'Real (Cloudflare DoH)',
      'HTTP headers': http ? 'Real (server fetch)' : 'Unavailable',
      'PageSpeed / Lighthouse': psi
        ? `Real (PageSpeed Insights API, ${psi.strategy}${psi.cached ? ', cached' : ''})`
        : env.PAGESPEED_API_KEY
          ? `Unavailable (${pageSpeedErrors.join(' | ') || 'unknown error'})`
          : 'Skipped (PAGESPEED_API_KEY not configured)',
      'Performance fallback': !psi && http ? 'Derived from backend fetch latency and HTML size' : 'Not used',
      'Accessibility fallback': !psi && http ? 'Derived from backend HTML audit' : 'Not used',
      'Best Practices fallback': !psi && http ? 'Derived from backend header/HTML audit' : 'Not used',
      'SEO fallback': !psi && http ? 'Derived from backend HTML/meta audit' : 'Not used',
      'IP Geolocation': geo ? 'Real (ipapi.co)' : 'Unavailable',
      WHOIS: rdap ? 'Real (RDAP)' : 'Unavailable',
      'Certificate Transparency': ct.length ? 'Real (crt.sh)' : 'Unavailable',
      'Archive / Wayback': archive ? 'Real (web.archive.org)' : 'Unavailable',
      'Security Observatory': observatory?.scan ? 'Real (Mozilla Observatory)' : 'Unavailable',
      'Threat Intel': urlhaus ? 'Real (abuse.ch URLhaus)' : 'Unavailable',
      'SSL Labs': sslLabs ? 'Real cached scan (SSL Labs)' : 'Unavailable',
      'Robots.txt': robots ? 'Real (server fetch)' : 'Unavailable',
      Sitemap: sitemap ? 'Real (server fetch)' : 'Unavailable',
      'Security.txt': securityTxt ? 'Real (server fetch)' : 'Unavailable',
      Ports: 'Requires dedicated TCP scanner'
    },
    redirectChain: [{ url: `https://${domain}/`, status: http?.status || 'Fetch failed', target: http?.url || null }],
    httpProtocols: pair({
      'HTTP/1.1': 'Not exposed by fetch API',
      'HTTP/2': 'Not exposed by fetch API',
      'HTTP/3': 'Not exposed by fetch API',
      'ALPN negotiation': 'Not available on Cloudflare Workers',
      'Alt-Svc header': headers['alt-svc']
    }),
    hstsPreload: pair({
      'HSTS enabled': headers['strict-transport-security'] ? 'Yes' : 'No',
      'Max-age': headers['strict-transport-security'],
      includeSubDomains: headers['strict-transport-security']?.includes('includeSubDomains') ? 'Yes' : 'No',
      'preload directive': headers['strict-transport-security']?.includes('preload') ? 'Present' : 'Not present',
      'Chrome preload list': 'Not tested',
      'Eligible for preload': 'Requires hstspreload.org validation'
    }),
    ctLogs: pair({
      'CT compliance': ct.length ? 'Entries found in public logs' : 'Not available',
      'Log entries found': ct.length,
      'Earliest entry': ct.at(-1)?.not_before,
      'Latest entry': ct[0]?.not_before,
      'Issuing CAs observed': issuerNames.join(', '),
      'Known certificates': ct.length
    }),
    dnssecValidation: pair({
      Status: rdap?.secureDNS?.delegationSigned === true || dsRecords.length ? 'signedDelegation' : rdap?.secureDNS ? 'unsigned' : 'Unknown',
      'DS record': dsRecords.length ? dsRecords.join(', ') : rdap?.secureDNS?.dsData?.length ? 'Present in RDAP' : 'Not found',
      'DNSKEY algorithm': rdap?.secureDNS?.keyData?.[0]?.algorithm,
      DNSKEY: dnskeyRecords.length ? `${dnskeyRecords.length} DNSKEY record(s)` : 'Not found',
      'Chain of trust': dsRecords.length && dnskeyRecords.length ? 'DS and DNSKEY observed via DoH' : 'Partial validation only'
    }),
    domainRank: pair({
      'Tranco rank': trancoRank ? `#${trancoRank}` : 'Not ranked or unavailable',
      'PageSpeed source': psi ? 'Available' : 'Unavailable',
      'Domain age': whois.Created !== 'Not available' ? `Since ${whois.Created}` : 'Not available',
      Category: 'Not classified',
      'Global traffic trend': 'Not tested'
    }),
    archiveHistory: pair({
      'Available in Wayback': archive?.available?.archived_snapshots?.closest?.available ? 'Yes' : 'No',
      'Total snapshots': archive?.totalSnapshots,
      'First snapshot timestamp': archive?.firstTimestamp,
      'Latest snapshot': archive?.available?.archived_snapshots?.closest?.url,
      'Closest timestamp': archive?.available?.archived_snapshots?.closest?.timestamp,
      'Wayback URL': `https://web.archive.org/web/*/${domain}`
    }),
    socialTags: pair({
      'SEO score source': psi ? 'Lighthouse' : http ? 'Backend heuristic from HTML/meta' : 'Unavailable',
      'SEO score': scores.seo != null ? `${scores.seo}/100` : null,
      'Document title': signals.title || 'Not found',
      'Title length': signals.title ? `${signals.title.length} characters` : null,
      'og:title': getMeta(html, 'og:title'),
      'og:description': getMeta(html, 'og:description'),
      'og:image': getMeta(html, 'og:image'),
      'twitter:card': getMeta(html, 'twitter:card'),
      'canonical URL': signals.canonical || 'Not found',
      'meta description': signals.metaDescription,
      'Meta description length': signals.metaDescription !== 'Not found' ? `${signals.metaDescription.length} characters` : null,
      'Robots meta': signals.robotsMeta,
      'Structured data blocks': signals.structuredData,
      'Hreflang alternates': signals.hreflang,
      'Viewport meta': signals.viewport ? 'Present' : 'Not found',
      favicon: hasTag(html, /<link[^>]+rel=["'][^"']*icon/i),
      'manifest.json': hasTag(html, /<link[^>]+rel=["']manifest/i)
    }),
    sitemapAnalysis: pair({
      Status: sitemap ? `Fetched (${sitemap.status})` : 'Not found',
      'URL tested': `https://${domain}/sitemap.xml`,
      'Pages indexed': sitemapParsed.urls,
      'Nested sitemaps': sitemapParsed.sitemaps,
      'Last modified entries': sitemapParsed.lastmods,
      Format: sitemapParsed.format,
      'Final URL': sitemap?.url
    }),
    robotsAnalysis: pair({
      Status: robots ? `Fetched (${robots.status})` : 'Not found',
      'User-agent rules': robotsParsed.agents.length,
      'Disallow paths': robotsParsed.disallow.slice(0, 12).join(', ') || 'None',
      'Allow paths': robotsParsed.allow.slice(0, 12).join(', ') || 'None',
      'Sitemap reference': robotsParsed.sitemaps.join(', ') || 'Not found',
      'Blocks AI crawlers': robotsParsed.aiCrawlerRules ? 'Yes' : 'No',
      'Final URL': robots?.url
    }),
    cookieAnalysis: pair({
      'Set-Cookie headers': headers['set-cookie'] ? 'Present' : 'Not exposed/present',
      'Secure flag': headers['set-cookie']?.includes('Secure') ? 'Present in exposed header' : 'Not available',
      'HttpOnly flag': headers['set-cookie']?.includes('HttpOnly') ? 'Present in exposed header' : 'Not available',
      'SameSite attribute': headers['set-cookie']?.includes('SameSite') ? 'Present in exposed header' : 'Not available'
    }),
    associatedDomains: [{ domain: `*.${domain}`, registered: false, sameOwner: 'Not tested - requires registry lookups per TLD' }],
    nsLocations: dns.NS.map((ns) => ({ ns, location: 'Not geolocated', ipv4: 'Not resolved' })),
    wafDetection: pair({
      'WAF detected': headers['cf-ray'] ? 'Cloudflare signal detected' : 'Not detected',
      Provider: headers['cf-ray'] ? 'Cloudflare' : 'Not detected',
      Evidence: headers['cf-ray'] ? 'cf-ray response header' : 'No WAF-specific headers found',
      'DDoS protection': headers['cf-ray'] ? 'Likely Cloudflare edge' : 'Not tested'
    }),
    carbonDetail: pair({
      'CO2 per visit': co2PerVisit ? `${co2PerVisit.toFixed(3)} g` : 'Not calculated',
      'Page weight': pageWeightBytes ? `${(pageWeightBytes / 1024).toFixed(0)} KiB` : auditValue(psi, 'total-byte-weight'),
      'Energy per visit': pageWeightMb ? `${(pageWeightMb * 0.0006).toFixed(5)} kWh` : 'Not calculated',
      'Monthly CO2 (10K visits)': co2PerVisit ? `${((co2PerVisit * 10000) / 1000).toFixed(2)} kg` : 'Not calculated',
      'Green hosting': 'Not tested'
    }),
    latencyRegions: [{ region: 'Cloudflare Worker -> origin', latency: http?.durationMs ?? null }],
    tlsCiphers: pair({
      'TLS source': sslLabs ? 'SSL Labs cached scan' : 'Unavailable',
      'SSL Labs status': sslLabs?.status,
      'Endpoint IP': sslEndpoint?.ipAddress,
      'TLS 1.3 ciphers': sslDetails?.suites?.list?.filter((suite: any) => suite.protocol === 772).map((suite: any) => suite.name).slice(0, 8).join(', '),
      'TLS 1.2 ciphers': sslDetails?.suites?.list?.filter((suite: any) => suite.protocol === 771).map((suite: any) => suite.name).slice(0, 8).join(', '),
      'Forward secrecy': sslDetails?.forwardSecrecy ? 'Supported' : 'Not confirmed',
      'Key exchange': sslDetails?.key?.alg,
      'SSL Labs grade': sslEndpoint?.grade,
      'OCSP stapling': sslDetails?.ocspStapling ? 'Enabled' : 'Not enabled / unknown',
      'Certificate chain': ct.length ? 'CT entries observed, chain not validated' : 'Not tested'
    }),
    serverFeatures: pair({
      'Best Practices score source': psi ? 'Lighthouse' : http ? 'Backend heuristic from headers/HTML' : 'Unavailable',
      'Best Practices score': scores.bestPractices != null ? `${scores.bestPractices}/100` : null,
      Compression: headers['content-encoding'],
      'Cache-Control': headers['cache-control'],
      HSTS: signals.hasHsts ? 'Present' : 'Not found',
      CSP: signals.hasCsp ? 'Present' : 'Not found',
      'Frame protection': signals.hasFrame ? 'Present' : 'Not found',
      'Referrer policy': signals.hasReferrer ? 'Present' : 'Not found',
      'Content type sniffing protection': signals.hasContentTypeOptions ? 'Present' : 'Not found',
      'Permissions policy': signals.hasPermissionsPolicy ? 'Present' : 'Not found',
      'Mixed content signals': signals.mixedContent ? 'Detected' : 'Not detected',
      'X-Powered-By': headers['x-powered-by'],
      'Server timing': headers['server-timing'],
      'Content-Type': headers['content-type']
    }),
    performanceMetrics: pair({
      'Lighthouse source': psi ? `PageSpeed Insights ${psi.strategy}${psi.cached ? ' cached' : ''}` : 'Unavailable',
      'Selected Lighthouse strategy': psi?.strategy || 'Fallback only',
      'Mobile scores': Object.entries(scoresByStrategy.mobile)
        .map(([key, value]) => `${key}: ${value ?? 'N/A'}`)
        .join(', '),
      'Desktop scores': Object.entries(scoresByStrategy.desktop)
        .map(([key, value]) => `${key}: ${value ?? 'N/A'}`)
        .join(', '),
      'PageSpeed error': psi ? 'None' : pageSpeedErrors.join(' | ') || 'Unknown',
      'Performance score source': psi ? 'Lighthouse' : http ? 'Backend heuristic' : 'Unavailable',
      'PageSpeed mobile': psiMobile?.data ? (psiMobile.cached ? 'Fetched from cache' : 'Fetched live') : psiMobile?.error,
      'PageSpeed desktop': psiDesktop?.data ? (psiDesktop.cached ? 'Fetched from cache' : 'Fetched live') : psiDesktop?.error,
      'API key configured': env.PAGESPEED_API_KEY ? 'Yes' : 'No',
      'Desktop live audit enabled': runDesktopPageSpeed ? 'Yes' : 'No',
      'PageSpeed timeout budget': `${Math.round(pageSpeedTimeoutMs / 1000)}s`,
      'Field LCP': cruxMetric(psi, 'LARGEST_CONTENTFUL_PAINT_MS'),
      'Field CLS': cruxMetric(psi, 'CUMULATIVE_LAYOUT_SHIFT_SCORE'),
      'Field FCP': cruxMetric(psi, 'FIRST_CONTENTFUL_PAINT_MS'),
      'Field INP': cruxMetric(psi, 'INTERACTION_TO_NEXT_PAINT'),
      'Largest Contentful Paint': auditValue(psi, 'largest-contentful-paint'),
      'First Input Delay': auditValue(psi, 'max-potential-fid'),
      'Cumulative Layout Shift': auditValue(psi, 'cumulative-layout-shift'),
      'First Contentful Paint': auditValue(psi, 'first-contentful-paint'),
      'Time to First Byte': auditValue(psi, 'server-response-time'),
      'Total Blocking Time': auditValue(psi, 'total-blocking-time'),
      'Speed Index': auditValue(psi, 'speed-index'),
      Interactive: auditValue(psi, 'interactive'),
      Requests: auditValue(psi, 'network-requests'),
      'Transfer size': auditValue(psi, 'total-byte-weight'),
      'Backend fetch latency': http?.durationMs ? `${http.durationMs} ms` : null,
      'Fetched HTML bytes': http?.bytes ? `${http.bytes} bytes` : null,
      'DOM links': signals.links,
      'Relative links': signals.relativeLinks,
      'External links': signals.externalLinks,
      'Image tags': signals.images,
      'Lazy images': signals.lazyImages,
      'Script tags': signals.scripts,
      'Async/defer scripts': signals.asyncScripts,
      'Stylesheets': signals.stylesheets,
      Preloads: signals.preloads,
      Preconnects: signals.preconnects
    }),
    accessibilityAnalysis: pair({
      'Lighthouse source': psi ? `PageSpeed Insights ${psi.strategy}` : 'Unavailable',
      'Score source': psi ? 'Lighthouse' : http ? 'Backend heuristic from HTML' : 'Unavailable',
      'Accessibility score': scores.accessibility != null ? `${scores.accessibility}/100` : null,
      'ARIA landmarks': auditValue(psi, 'landmark-one-main'),
      'Alt text coverage': auditValue(psi, 'image-alt'),
      'Color contrast': auditValue(psi, 'color-contrast'),
      'Heading hierarchy': auditValue(psi, 'heading-order'),
      'Form labels': auditValue(psi, 'label'),
      'Language declared': auditValue(psi, 'html-has-lang'),
      'HTML lang attribute': signals.hasLang ? 'Present' : 'Not found',
      'Main landmark': signals.hasMain ? 'Present' : 'Not found',
      Headings: signals.headings,
      'H1 count': signals.h1,
      Images: signals.images,
      'Images with alt': signals.imagesWithAlt,
      'Backend alt coverage': `${signals.altCoverage}%`,
      'Form controls': signals.inputs,
      Forms: signals.forms,
      'Backend label signal': `${signals.labelCoverage}%`,
      'Viewport meta': signals.viewport ? 'Present' : 'Not found',
      'WCAG source': psi ? 'Real Lighthouse accessibility audits' : http ? 'Backend heuristic, not full WCAG' : 'Unavailable'
    }),
    networkInfo: pair({
      ASN: geo?.asn,
      'AS Organization': geo?.org,
      'Network block': geo?.network,
      'IP address': primaryIp,
      City: geo?.city,
      Region: geo?.region,
      Country: geo?.country_name,
      Coordinates: geo?.latitude && geo?.longitude ? `${geo.latitude}, ${geo.longitude}` : null,
      Timezone: geo?.timezone,
      'Data source': geo ? 'Real (ipapi.co)' : 'Unavailable'
    }),
    linkAnalysis: pair({
      'Total links': signals.links,
      'Relative/internal links': signals.relativeLinks,
      'Same-page or query links': html ? countMatches(html, /href=["'](#|\?)/gi) : null,
      'Absolute links': signals.externalLinks,
      'Internal links': html ? Math.max(signals.links - signals.externalLinks + countMatches(html, new RegExp(`href=["']https?:\\/\\/(www\\.)?${domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'gi')), 0) : null,
      'External links': signals.externalLinks,
      'Broken links detected': 'Requires crawler backend',
      'Nofollow links': html ? countMatches(html, /rel=["'][^"']*nofollow/gi) : null,
      'Canonical URL': signals.canonical || 'Not found',
      'Hreflang links': signals.hreflang,
      'Outbound domains': 'Requires crawler backend'
    }),
    securityTxtDetail: pair({
      Status: securityTxt ? `Fetched (${securityTxt.status})` : 'Not found',
      Location: `https://${domain}/.well-known/security.txt`,
      Contact: securityTxt?.text.match(/^Contact:\s*(.+)$/im)?.[1],
      Expires: securityTxt?.text.match(/^Expires:\s*(.+)$/im)?.[1],
      Encryption: securityTxt?.text.match(/^Encryption:\s*(.+)$/im)?.[1],
      Policy: securityTxt?.text.match(/^Policy:\s*(.+)$/im)?.[1],
      'Preferred languages': securityTxt?.text.match(/^Preferred-Languages:\s*(.+)$/im)?.[1],
      'Final URL': securityTxt?.url
    }),
    dnsPropagation: [{ server: 'Cloudflare DoH', location: 'Global', status: dns.A.length || dns.AAAA.length ? 'Resolved' : 'No address records', ip: dns.A[0] || dns.AAAA[0] || 'Not resolved' }]
  };

  return report;
}
