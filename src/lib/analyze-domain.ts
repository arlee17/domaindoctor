const dnsTypeCodes = { A: 1, AAAA: 28, NS: 2, MX: 15, TXT: 16, SOA: 6, CNAME: 5, SRV: 33, CAA: 257, DS: 43, DNSKEY: 48 };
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

async function fetchText(url: string, init: RequestInit = {}, timeout = 10000, observeErrors = false) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal, redirect: 'follow' });
    if (!response.ok && !observeErrors) return null;
    const observed = {
      redirected: response.redirected,
      url: response.url,
      status: response.status,
      headers: response.headers
    };
    const reader = response.body?.getReader();
    if (!reader) return { ...observed, text: '', bytes: 0 };

    try {
      const decoder = new TextDecoder();
      let bytes = 0;
      let text = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) return { ...observed, text: text + decoder.decode(), bytes };
        bytes += value.byteLength;
        if (bytes > 500000) {
          await reader.cancel().catch(() => undefined);
          return { ...observed, text: null, bytes: null };
        }
        text += decoder.decode(value, { stream: true });
      }
    } catch {
      return { ...observed, text: null, bytes: null };
    }
  } catch {
    return null;
  } finally {
    clearTimeout(id);
  }
}

async function queryDns(name: string, type: DnsType | 'DS' | 'DNSKEY' | 'DMARC' | 'DKIM' | 'TLSRPT' | 'MTASTS', resolver: 'cloudflare' | 'google' = 'cloudflare') {
  const dnsType =
    type === 'DMARC' || type === 'DKIM' || type === 'TLSRPT' || type === 'MTASTS' ? 'TXT' : type;
  const url = new URL(resolver === 'google' ? 'https://dns.google/resolve' : 'https://cloudflare-dns.com/dns-query');
  url.searchParams.set('name', name);
  url.searchParams.set('type', dnsType);
  const data = await fetchJson(url.toString(), { headers: { accept: 'application/dns-json' } }, 8000);
  if (data?.Status === 3 && !data.TC) return [];
  if (data?.Status !== 0 || data.TC || (data.Answer != null && !Array.isArray(data.Answer))) return null;
  return (data.Answer || [])
    .filter((answer: { type: number; data?: string }) => answer.type === dnsTypeCodes[dnsType] && typeof answer.data === 'string')
    .map((answer: { data: string }) => dnsType === 'TXT' ? answer.data.replace(/^"|"$/g, '') : answer.data) as string[];
}

async function getDnsRecords(domain: string) {
  const entries = await Promise.all(dnsTypes.map(async (type) => [type, await queryDns(domain, type)] as const));
  return {
    dns: Object.fromEntries(entries.map(([type, records]) => [type, records ?? []] as const)) as DnsRecords,
    dnsUnavailable: entries.filter(([, records]) => records === null).map(([type]) => type)
  };
}

async function discoverSubdomains(domain: string, limit = 6, includeAAAA = false) {
  const checks = subdomainPrefixes.slice(0, limit).map(async (prefix) => {
    const host = `${prefix}.${domain}`;
    const [a, aaaa, cname] = await Promise.all([
      queryDns(host, 'A'),
      includeAAAA ? queryDns(host, 'AAAA') : Promise.resolve([]),
      queryDns(host, 'CNAME')
    ]);
    const addresses = [...(a ?? []), ...(aaaa ?? [])];
    const records = [...new Set([...addresses, ...(cname ?? [])])];
    const types = [a?.length ? 'A' : null, aaaa?.length ? 'AAAA' : null, cname?.length ? 'CNAME' : null].filter(Boolean);
    return records.length ? { host, records, types, addresses } : null;
  });
  return (await Promise.all(checks)).filter((item) => item !== null);
}

async function getMailPolicies(domain: string, dns: DnsRecords, dnsUnavailable: DnsType[], dkimSelectors = ['default', 'google']) {
  const txt = dns.TXT || [];
  const dkimChecks = dkimSelectors.map((selector) => queryDns(`${selector}._domainkey.${domain}`, 'DKIM'));
  const [dmarc, mtaSts, tlsRpt, ...dkimResults] = await Promise.all([
    queryDns(`_dmarc.${domain}`, 'DMARC'),
    queryDns(`_mta-sts.${domain}`, 'MTASTS'),
    queryDns(`_smtp._tls.${domain}`, 'TLSRPT'),
    ...dkimChecks
  ]);
  const spf = txt.find((record) => /^v=spf1(?:\s|$)/i.test(record)) || (dnsUnavailable.includes('TXT') ? 'Unavailable' : 'Not found');
  const dkimRecords = dkimResults.filter((records) => records?.some((record) => /^v=DKIM1(?:;|\s|$)/i.test(record)));
  const dmarcRecord = dmarc?.find((record) => /^v=DMARC1(?:;|\s|$)/i.test(record)) || (dmarc === null ? 'Unavailable' : 'Not found');
  const mtaStsRecord = mtaSts?.find((record) => /^v=STSv1(?:;|\s|$)/i.test(record)) || (mtaSts === null ? 'Unavailable' : 'Not found');
  const tlsRptRecord = tlsRpt?.find((record) => /^v=TLSRPTv1(?:;|\s|$)/i.test(record)) || (tlsRpt === null ? 'Unavailable' : 'Not found');

  return {
    SPF: spf,
    DKIM: dkimRecords.length ? `${dkimRecords.length} selector(s) published` : dkimResults.some((records) => records === null) ? 'Unavailable for some selectors' : 'Not found for tested selectors',
    DMARC: dmarcRecord,
    MX: dns.MX.join(', ') || (dnsUnavailable.includes('MX') ? 'Unavailable' : 'Not found'),
    MTA_STS: mtaStsRecord,
    TLS_RPT: tlsRptRecord
  };
}

async function getRdap(domain: string) {
  const data = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {}, 10000);
  return data?.objectClassName === 'domain' ? data : null;
}

async function getIpRegistration(ip: string | null) {
  if (!ip) return null;
  const data = await fetchJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {}, 8000);
  return data?.objectClassName === 'ip network' ? data : null;
}

async function getRoutingInfo(ip: string | null) {
  if (!ip) return null;
  const data = await fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, {}, 8000);
  return data?.status === 'ok' && data.data && typeof data.data === 'object' ? data.data : null;
}

async function getCrtSh(domain: string) {
  const data = await fetchJson(`https://crt.sh/?q=%25.${domain}&output=json`, {}, 12000);
  if (isApiError(data)) return [];
  return Array.isArray(data) ? data.slice(0, 100) : [];
}

async function getArchiveData(domain: string) {
  const data = await fetchJson(`https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`, {}, 10000);
  return data?.archived_snapshots && typeof data.archived_snapshots === 'object' ? data : null;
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
    'lighthouseResult(finalUrl,finalDisplayedUrl,fetchTime,categories,audits),loadingExperience(metrics),originLoadingExperience(metrics)'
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
  const startedAt = performance.now();
  const response = await fetchText(`https://${domain}/`, {}, 12000, true);
  if (!response) return null;
  const headers = Object.fromEntries(response.headers.entries());
  const html = /^text\/html(?:;|$)/i.test(headers['content-type'] ?? '') ? response.text : null;
  return { ...response, headers, html, durationMs: Math.round(performance.now() - startedAt) };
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
  return fetchText(`https://${domain}/robots.txt`, {}, 8000, true);
}

async function getSitemap(domain: string) {
  return fetchText(`https://${domain}/sitemap.xml`, {}, 10000, true);
}

async function getSecurityTxt(domain: string) {
  return fetchText(`https://${domain}/.well-known/security.txt`, {}, 8000, true);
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
  return { disallow, allow, sitemaps, agents };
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
  if (!audit || ['error', 'notApplicable', 'manual'].includes(audit.scoreDisplayMode)) return 'Not available';
  if (audit.displayValue) return audit.displayValue;
  if (typeof audit.numericValue === 'number') return `${audit.numericValue} ${audit.numericUnit || ''}`.trim();
  if (audit.scoreDisplayMode === 'binary' && (audit.score === 0 || audit.score === 1)) return audit.score === 1 ? 'Passed (Lighthouse)' : 'Failed (Lighthouse)';
  return 'Not available';
}

function auditNumeric(psi: any, id: string) {
  const audit = psi?.data?.lighthouseResult?.audits?.[id] || psi?.lighthouseResult?.audits?.[id];
  return typeof audit?.numericValue === 'number' ? audit.numericValue : null;
}

function cruxMetric(psi: any, metric: string) {
  const source = psi?.data || psi;
  const page = source?.loadingExperience?.metrics?.[metric];
  const field = typeof page?.percentile === 'number' ? page : source?.originLoadingExperience?.metrics?.[metric];
  if (typeof field?.percentile !== 'number') return null;
  const value = metric === 'CUMULATIVE_LAYOUT_SHIFT_SCORE' ? field.percentile / 100 : `${field.percentile} ms`;
  return `${value} (${field === page ? 'page' : 'origin'}${field.category ? `, ${field.category}` : ''})`;
}

function statusFromHeader(headers: Record<string, string> | null, header: string) {
  if (!headers) return [null, 'Not available'] as const;
  const key = header.toLowerCase();
  return [Object.hasOwn(headers, key), headers[key] ?? 'Not returned'] as const;
}

function dnsHealth(dns: DnsRecords, dnsUnavailable: DnsType[], subdomains: any[], rdap: any) {
  const hasSpf = dns.TXT.some((record) => record.includes('v=spf1'));
  return pair({
    'A records': dnsUnavailable.includes('A') ? null : dns.A.length,
    'AAAA records': dnsUnavailable.includes('AAAA') ? null : dns.AAAA.length,
    'Name servers': dnsUnavailable.includes('NS') ? null : dns.NS.length,
    'Mail exchangers': dnsUnavailable.includes('MX') ? null : dns.MX.length,
    'TXT records': dnsUnavailable.includes('TXT') ? null : dns.TXT.length,
    'CAA policy': dnsUnavailable.includes('CAA') ? 'Unavailable' : dns.CAA.length ? `${dns.CAA.length} record(s)` : 'Not published',
    'SPF at root': dnsUnavailable.includes('TXT') ? 'Unavailable' : hasSpf ? 'Published' : 'Not found',
    DNSSEC: rdap?.secureDNS?.delegationSigned === true ? 'signedDelegation' : rdap?.secureDNS?.delegationSigned === false ? 'unsigned' : 'Unknown',
    'Resolved subdomains': subdomains.length,
  });
}

type HtmlElement = { getAttribute(name: string): string | null };
interface HtmlParser {
  on(selector: string, handler: { element?(element: HtmlElement): void; text?(chunk: { text: string }): void }): HtmlParser;
  transform(response: Response): Response;
}
const WorkerHtmlParser = (globalThis as typeof globalThis & { HTMLRewriter?: new () => HtmlParser }).HTMLRewriter;

async function inspectHtml(html: string, pageUrl: string) {
  if (!WorkerHtmlParser) return null;
  const selectors = {
    headings: 'h1,h2,h3,h4,h5,h6',
    h1: 'h1',
    images: 'img',
    imagesWithAlt: 'img[alt]',
    lazyImages: 'img[loading="lazy" i]',
    formControls: 'input,select,textarea',
    forms: 'form',
    scripts: 'script',
    asyncScripts: 'script[async],script[defer]',
    stylesheets: 'link[rel~="stylesheet" i]',
    preloads: 'link[rel~="preload" i]',
    preconnects: 'link[rel~="preconnect" i]',
    structuredData: 'script[type="application/ld+json" i]',
    hreflang: 'link[rel~="alternate" i][hreflang]'
  } as const;
  const counts = Object.fromEntries(Object.keys(selectors).map((key) => [key, 0])) as Record<keyof typeof selectors, number>;
  const meta = new Map<string, string>();
  const links: { href: string; nofollow: boolean }[] = [];
  let title = '';
  let canonical: string | null = null;
  let baseHref: string | null = null;
  let lang: string | null = null;
  let icon: string | null = null;
  let manifest: string | null = null;

  try {
    const parser = new WorkerHtmlParser();
    for (const [key, selector] of Object.entries(selectors) as [keyof typeof selectors, string][]) {
      parser.on(selector, { element() { counts[key]++; } });
    }
    await parser
      .on('title', { text(chunk) { title += chunk.text; } })
      .on('meta[content]', { element(element) {
        const name = (element.getAttribute('name') ?? element.getAttribute('property'))?.toLowerCase();
        if (name && !meta.has(name)) meta.set(name, element.getAttribute('content') ?? '');
      } })
      .on('html[lang]', { element(element) { lang ??= element.getAttribute('lang'); } })
      .on('link[rel~="canonical" i][href]', { element(element) { canonical ??= element.getAttribute('href'); } })
      .on('link[rel~="icon" i][href]', { element(element) { icon ??= element.getAttribute('href'); } })
      .on('link[rel~="manifest" i][href]', { element(element) { manifest ??= element.getAttribute('href'); } })
      .on('base[href]', { element(element) { baseHref ??= element.getAttribute('href'); } })
      .on('a[href]', { element(element) {
        links.push({
          href: element.getAttribute('href') ?? '',
          nofollow: (element.getAttribute('rel') ?? '').toLowerCase().split(/\s+/).includes('nofollow')
        });
      } })
      .transform(new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }))
      .arrayBuffer();

    const page = new URL(pageUrl);
    const base = URL.parse(baseHref ?? pageUrl, page) ?? page;
    let sameOrigin = 0;
    let otherOrigin = 0;
    let nofollow = 0;
    const outboundHosts = new Set<string>();
    for (const link of links) {
      const url = URL.parse(link.href, base);
      if (link.nofollow) nofollow++;
      if (url?.protocol !== 'http:' && url?.protocol !== 'https:') continue;
      if (url.origin === page.origin) sameOrigin++;
      else {
        otherOrigin++;
        outboundHosts.add(url.hostname);
      }
    }
    return {
      ...counts, title: title.trim(), canonical, lang, icon, manifest, meta,
      anchors: links.length, sameOrigin, otherOrigin, nofollow, outboundHosts: outboundHosts.size
    };
  } catch {
    return null;
  }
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
  const { dns, dnsUnavailable } = await getDnsRecords(domain);
  const primaryIp = dns.A[0] ?? dns.AAAA[0] ?? null;
  const pageSpeed = Promise.all([
    getPageSpeed(domain, 'mobile', env.PAGESPEED_API_KEY, { timeoutMs: pageSpeedTimeoutMs }),
    getPageSpeed(domain, 'desktop', env.PAGESPEED_API_KEY, {
      allowLive: runDesktopPageSpeed,
      timeoutMs: pageSpeedTimeoutMs
    })
  ]);
  const [
    subdomains,
    rdap,
    ipRegistration,
    routingInfo,
    googleV4,
    googleV6,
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
    getIpRegistration(primaryIp),
    getRoutingInfo(primaryIp),
    queryDns(domain, 'A', 'google'),
    queryDns(domain, 'AAAA', 'google'),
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
  const [mail, [psiMobile, psiDesktop]] = await Promise.all([getMailPolicies(domain, dns, dnsUnavailable, dkimSelectors), pageSpeed]);
  const robotsParsed = /^text\/plain(?:;|$)/i.test(robots?.headers.get('content-type') ?? '') && robots?.status === 200 && robots.text !== null
    ? parseRobots(robots.text) : null;
  const psi = psiMobile?.data?.lighthouseResult ? psiMobile : psiDesktop?.data?.lighthouseResult ? psiDesktop : null;
  const lighthouse = psi?.data?.lighthouseResult;
  const lighthouseUrl = lighthouse?.finalDisplayedUrl ?? lighthouse?.finalUrl;
  const lighthouseRequests = lighthouse?.audits?.['network-requests']?.details?.items;
  const lighthouseDocument = lighthouseUrl && Array.isArray(lighthouseRequests)
    ? lighthouseRequests.find((item) => item.resourceType === 'Document' && item.url === lighthouseUrl)
    : null;
  const pageSpeedErrors = [psiMobile, psiDesktop]
    .filter((result) => result?.error)
    .map((result) => `${result.strategy}: ${result.error}`);
  const pageWeightBytes = auditNumeric(psi, 'total-byte-weight');
  const sslEndpoint = sslLabs?.status === 'READY' ? sslLabs.endpoints?.[0] : null;
  const sslDetails = sslEndpoint?.details;
  const leafId = sslDetails?.certChains?.find((chain: { noSni?: boolean }) => !chain.noSni)?.certIds?.[0];
  const leafCert = leafId ? sslLabs?.certs?.find((cert: { id: string }) => cert.id === leafId) : null;
  const suites: { protocol: number; list: { name: string }[] }[] = Array.isArray(sslDetails?.suites) ? sslDetails.suites : [];
  const scores = lighthouseScores(psi);
  const headers = http?.headers || {};
  const html = http?.html != null && http.url ? await inspectHtml(http.html, http.url) : null;
  const scoresByStrategy = scoreBreakdown(psiMobile, psiDesktop);
  const availableScores = Object.values(scores).filter((score): score is number => score !== null);
  const overall = availableScores.length === 4 ? Math.round(availableScores.reduce((sum, score) => sum + score, 0) / 4) : null;
  const issuerNames = [...new Set(ct.map((entry: any) => entry.issuer_name).filter(Boolean))].slice(0, 5);
  const certNames = [...new Set(ct.flatMap((entry: any) => String(entry.name_value || '').split('\n')).filter(Boolean))].slice(0, 80);
  const rootIps = [...new Set([...dns.A, ...dns.AAAA, ...subdomains.flatMap((item) => item.addresses)])].slice(0, 30);

  const whois = pair({
    Registrar: rdap?.entities?.find((entity: any) => entity.roles?.includes('registrar'))?.vcardArray?.[1]?.find((row: any[]) => row[0] === 'fn')?.[3],
    Created: rdap?.events?.find((event: any) => event.eventAction === 'registration')?.eventDate,
    Updated: rdap?.events?.find((event: any) => event.eventAction === 'last changed')?.eventDate,
    Expires: rdap?.events?.find((event: any) => event.eventAction === 'expiration')?.eventDate,
    Status: rdap?.status?.join(', '),
    DNSSEC: rdap?.secureDNS?.delegationSigned === true ? 'signedDelegation' : rdap?.secureDNS?.delegationSigned === false ? 'unsigned' : 'Unknown',
    TLD: `.${domain.split('.').at(-1)}`,
    'Name servers': dns.NS.join(', ') || 'Not available',
    'Data source': rdap ? 'Real (RDAP)' : 'Unavailable'
  });

  const networkInfo = pair({
    'Queried IP': primaryIp,
    'Registered network name': ipRegistration?.name,
    'Registration handle': ipRegistration?.handle,
    'First IP in registered range': ipRegistration?.startAddress,
    'Last IP in registered range': ipRegistration?.endAddress,
    'Registry country code': ipRegistration?.country,
    'Registration source': ipRegistration ? 'IP RDAP registry record' : null,
    'Announced prefix (RIPE RIS)': routingInfo?.prefix,
    'Origin ASNs (RIPE RIS)': routingInfo?.asns
  });
  const server = pair({
    'IPv4 DNS answer': dns.A[0],
    'IPv6 DNS answer': dns.AAAA[0],
    'Registered IP network': ipRegistration?.name,
    'Server response header': headers.server,
    'X-Powered-By response header': headers['x-powered-by']
  });

  const securityTxtBody = securityTxt?.status === 200 && /^text\/plain(?:;|$)/i.test(securityTxt.headers.get('content-type') ?? '') ? securityTxt.text : null;
  const report = {
    domain,
    generatedAt: new Date().toISOString(),
    overall,
    scores,
    scoresByStrategy,
    primaryScoreStrategy: psi?.strategy ?? null,
    registrar: whois.Registrar,
    dns: Object.fromEntries(dnsTypes.map((type) => [type, dnsUnavailable.includes(type) ? null : dns[type]])),
    dnsUnavailable,
    subdomains,
    dnsHealth: dnsHealth(dns, dnsUnavailable, subdomains, rdap),
    ipInventory: rootIps,
    endpointSurface: [
      { label: 'HTTP request', url: `https://${domain}/`, status: http ? `Final HTTP ${http.status}` : 'No HTTP response' },
      ...subdomains.map((item) => ({ label: 'DNS lookup', url: item.host, status: 'DNS answer returned' }))
    ],
    whois,
    ssl: pair({
      'Certificate transparency': ct.length ? 'Entries observed (not a validity check)' : 'Not available',
      'Issuers in CT results': issuerNames.join(', ') || null,
      'Reported endpoint IP': sslEndpoint?.ipAddress,
      'Leaf certificate key algorithm (SSL Labs)': leafCert?.keyAlg,
      'Protocols reported by SSL Labs': sslDetails?.protocols?.map((protocol: any) => `${protocol.name} ${protocol.version}`).join(', '),
      'Names observed in CT': certNames.slice(0, 12).join(', ') || null,
      'Observatory grade': observatory?.scan?.grade,
      'Observatory score': observatory?.scan?.score,
      'Leaf certificate SHA-256 fingerprint (SSL Labs)': leafCert?.sha256Hash,
      'SSL Labs grade': sslEndpoint?.grade,
      'SSL Labs result status': sslLabs?.status,
      'CT data source': ct.length ? 'crt.sh' : null
    }),
    headers: [
      ['Strict-Transport-Security', ...statusFromHeader(http ? headers : null, 'strict-transport-security')],
      ['Content-Security-Policy', ...statusFromHeader(http ? headers : null, 'content-security-policy')],
      ['X-Frame-Options', ...statusFromHeader(http ? headers : null, 'x-frame-options')],
      ['Referrer-Policy', ...statusFromHeader(http ? headers : null, 'referrer-policy')],
      ['Permissions-Policy', ...statusFromHeader(http ? headers : null, 'permissions-policy')],
      ['X-Content-Type-Options', ...statusFromHeader(http ? headers : null, 'x-content-type-options')],
      ['Cross-Origin-Opener-Policy', ...statusFromHeader(http ? headers : null, 'cross-origin-opener-policy')]
    ],
    threats: pair({
      'URLhaus status': urlhaus?.query_status === 'no_results' ? 'No entries returned by URLhaus' : urlhaus?.query_status || 'Unavailable',
      'Online URLs reported by URLhaus': urlhaus?.urls_online,
      'Blocklist source': urlhaus ? 'abuse.ch URLhaus (real)' : 'Unavailable',
    }),
    mail,
    crawler: pair({
      'Requested URL': `https://${domain}/`,
      'Final response URL': http?.url,
      'Final response status': http?.status,
      'Fetch followed a redirect': http?.redirected,
      'Anchor elements with href in fetched HTML': html?.anchors
    }),
    server,
    ports: tcpScan.results.length
      ? tcpScan.results.map((result) => [String(result.port), 'TCP', result.status === 'Closed' ? 'Connection failed' : result.status, result.note])
      : [['TCP check', 'TCP', 'Not tested', 'No port measurements collected']],
    extras: pair({
      'TXT records returned': dnsUnavailable.includes('TXT') ? null : dns.TXT.length,
      'IPv4 records returned': dnsUnavailable.includes('A') ? null : dns.A.length,
      'IPv6 records returned': dnsUnavailable.includes('AAAA') ? null : dns.AAAA.length
    }),
    tech: pair({
      Server: headers.server,
      'X-Powered-By': headers['x-powered-by'],
      'X-Nextjs-Cache': headers['x-nextjs-cache'],
      'Content-Type': headers['content-type']
    }),
    risks: [
      http?.url?.startsWith('https:') && !Object.hasOwn(headers, 'strict-transport-security') && {
        level: 'Info',
        title: 'No HSTS header in the final HTTPS response',
        detail: http.url
      },
      psi == null && {
        level: 'Info',
        title: env.PAGESPEED_API_KEY ? 'Lighthouse/PageSpeed data unavailable' : 'PageSpeed API key not configured',
        detail: pageSpeedErrors.join(' | ') || 'No Lighthouse audit was returned.'
      }
    ].filter(Boolean),
    dataSourcesUsed: {
      'Analysis depth': analysisDepth,
      'Subdomain probe limit': String(subdomainProbeLimit),
      'Subdomain AAAA probes': includeSubdomainAAAA ? 'Enabled' : 'Disabled',
      'DKIM selectors checked': dkimSelectors.join(', ') || 'None',
      'TCP port scan': tcpScan.enabled ? `Enabled (${tcpScan.results.length} port(s), ${tcpScan.timeoutMs}ms timeout)` : 'Disabled',
      DNS: dnsUnavailable.length === dnsTypes.length ? 'Unavailable' : dnsUnavailable.length ? `Partial (Cloudflare DoH; unavailable: ${dnsUnavailable.join(', ')})` : 'Real (Cloudflare DoH)',
      Subdomains: 'Real (Cloudflare DoH)',
      'Mail policies': 'Real (Cloudflare DoH)',
      'HTTP headers': http ? 'Real (server fetch)' : 'Unavailable',
      'PageSpeed / Lighthouse': psi
        ? `Real (PageSpeed Insights API, ${psi.strategy}${psi.cached ? ', cached' : ''})`
        : env.PAGESPEED_API_KEY
          ? `Unavailable (${pageSpeedErrors.join(' | ') || 'unknown error'})`
          : 'Skipped (PAGESPEED_API_KEY not configured)',
      'IP registration': ipRegistration ? 'Real (RDAP)' : 'Unavailable',
      'BGP announcements': routingInfo ? 'Real (RIPEstat / RIS)' : 'Unavailable',
      'Second DNS resolver': googleV4 === null && googleV6 === null ? 'Unavailable' : 'Real (Google Public DNS)',
      WHOIS: rdap ? 'Real (RDAP)' : 'Unavailable',
      'Certificate Transparency': ct.length ? 'Real (crt.sh)' : 'Unavailable',
      'Archive / Wayback': archive ? 'Real (web.archive.org)' : 'Unavailable',
      'Security Observatory': observatory?.scan ? 'Real (Mozilla Observatory)' : 'Unavailable',
      'Threat Intel': urlhaus ? 'Real (abuse.ch URLhaus)' : 'Unavailable',
      'SSL Labs': sslEndpoint ? 'Real (SSL Labs completed scan)' : sslLabs?.status ? `Unavailable (${sslLabs.status})` : 'Unavailable',
      'Robots.txt': robots ? 'Real (server fetch)' : 'Unavailable',
      Sitemap: sitemap ? 'Real (server fetch)' : 'Unavailable',
      'Security.txt': securityTxt ? 'Real (server fetch)' : 'Unavailable',
      Ports: tcpScan.results.length ? 'Measured from the Worker; application services not identified' : 'Not tested'
    },
    httpResponse: pair({
      'Requested URL': `https://${domain}/`,
      'Final response URL (Worker)': http?.url,
      'Final response status (Worker)': http?.status,
      'Fetch followed a redirect (Worker)': http?.redirected,
      'Document URL (Lighthouse)': lighthouseDocument?.url,
      'Document HTTP status (Lighthouse)': lighthouseDocument?.statusCode,
      'Lighthouse audit time': lighthouse?.fetchTime
    }),
    httpProtocols: pair({
      'Alt-Svc header': headers['alt-svc']
    }),
    hstsPreload: pair({
      'Strict-Transport-Security header': headers['strict-transport-security']
    }),
    ctLogs: pair({
      'Log entries returned': ct.length || null,
      'Issuing CAs observed': issuerNames.join(', '),
      'Result limit': 100
    }),
    dnssecValidation: pair({
      'Signed delegation reported by registry': rdap?.secureDNS?.delegationSigned,
      'DS records returned by resolver': dsRecords,
      'DNSKEY algorithm': rdap?.secureDNS?.keyData?.[0]?.algorithm,
      'DNSKEY records returned by resolver': dnskeyRecords?.length ?? (dnskeyRecords === null ? null : 0)
    }),
    domainRank: pair({
      'Tranco rank': trancoRank ? `#${trancoRank}` : null
    }),
    archiveHistory: pair({
      'Wayback snapshot returned': archive ? archive.archived_snapshots.closest?.available === true : null,
      'Closest snapshot URL': archive?.archived_snapshots.closest?.url,
      'Closest timestamp': archive?.archived_snapshots.closest?.timestamp
    }),
    socialTags: pair({
      'Document title': html?.title,
      'og:title': html?.meta.get('og:title'),
      'og:description': html?.meta.get('og:description'),
      'og:image': html?.meta.get('og:image'),
      'twitter:card': html?.meta.get('twitter:card'),
      'Canonical link href': html?.canonical,
      'Meta description': html?.meta.get('description'),
      'Robots meta': html?.meta.get('robots'),
      'JSON-LD script elements': html?.structuredData,
      'Hreflang link elements': html?.hreflang,
      'Viewport meta': html?.meta.get('viewport'),
      'Icon link href': html?.icon,
      'Manifest link href': html?.manifest
    }),
    sitemapAnalysis: pair({
      'Requested URL': `https://${domain}/sitemap.xml`,
      'Final response URL': sitemap?.url,
      'HTTP status': sitemap?.status,
      'Content-Type': sitemap?.headers.get('content-type'),
      'Response body bytes': sitemap?.bytes
    }),
    robotsAnalysis: pair({
      'HTTP status': robots?.status,
      'User-Agent directives': robotsParsed?.agents.join(', '),
      'Disallow directives (first 12)': robotsParsed?.disallow.slice(0, 12).join(', '),
      'Allow directives (first 12)': robotsParsed?.allow.slice(0, 12).join(', '),
      'Sitemap directives': robotsParsed?.sitemaps.join(', '),
      'Final response URL': robots?.url
    }),
    cookieAnalysis: pair({
      'Set-Cookie header in final response': http ? (Object.hasOwn(headers, 'set-cookie') ? 'Present' : 'Not returned') : null
    }),
    associatedDomains: pair({ 'Domain ownership': 'Not verified' }),
    nameServers: dnsUnavailable.includes('NS') ? null : dns.NS,
    wafDetection: pair({
      'WAF enabled': 'Not verified',
      'CF-Ray response header': headers['cf-ray'],
      'DDoS protection': 'Not tested'
    }),
    carbonDetail: pair({
      'Page transfer size (Lighthouse)': pageWeightBytes != null ? `${(pageWeightBytes / 1024).toFixed(0)} KiB` : null,
      'Carbon emissions': 'Not measured'
    }),
    latencyRegions: [{ region: 'Worker request and body read', latency: http?.bytes != null ? http.durationMs : null }],
    tlsCiphers: pair({
      'TLS source': sslEndpoint ? 'SSL Labs completed scan' : 'Unavailable',
      'SSL Labs status': sslLabs?.status,
      'Endpoint IP': sslEndpoint?.ipAddress,
      'TLS 1.3 ciphers': suites.find((group) => group.protocol === 772)?.list?.map((suite) => suite.name),
      'TLS 1.2 ciphers': suites.find((group) => group.protocol === 771)?.list?.map((suite) => suite.name),
      'SSL Labs grade': sslEndpoint?.grade,
      'OCSP stapling reported by SSL Labs': sslDetails?.ocspStapling
    }),
    serverFeatures: pair({
      'Best Practices score source': psi ? 'Lighthouse' : 'Unavailable',
      'Best Practices score': scores.bestPractices != null ? `${scores.bestPractices}/100` : null,
      'Content-Encoding': headers['content-encoding'],
      'Cache-Control': headers['cache-control'],
      'Strict-Transport-Security': headers['strict-transport-security'],
      'Content-Security-Policy': headers['content-security-policy'],
      'X-Frame-Options': headers['x-frame-options'],
      'Referrer-Policy': headers['referrer-policy'],
      'X-Content-Type-Options': headers['x-content-type-options'],
      'Permissions-Policy': headers['permissions-policy'],
      'X-Powered-By': headers['x-powered-by'],
      'Server timing': headers['server-timing'],
      'Content-Type': headers['content-type']
    }),
    performanceMetrics: pair({
      'Lighthouse source': psi ? `PageSpeed Insights ${psi.strategy}${psi.cached ? ' cached' : ''}` : 'Unavailable',
      'Selected Lighthouse strategy': psi?.strategy || 'Unavailable',
      'Mobile scores': Object.entries(scoresByStrategy.mobile)
        .map(([key, value]) => `${key}: ${value ?? 'N/A'}`)
        .join(', '),
      'Desktop scores': Object.entries(scoresByStrategy.desktop)
        .map(([key, value]) => `${key}: ${value ?? 'N/A'}`)
        .join(', '),
      'PageSpeed provider messages': pageSpeedErrors.join(' | ') || null,
      'Performance score source': psi ? 'Lighthouse' : 'Unavailable',
      'PageSpeed mobile': psiMobile?.data ? (psiMobile.cached ? 'Fetched from cache' : 'Fetched live') : psiMobile?.error,
      'PageSpeed desktop': psiDesktop?.data ? (psiDesktop.cached ? 'Fetched from cache' : 'Fetched live') : psiDesktop?.error,
      'Field LCP': cruxMetric(psi, 'LARGEST_CONTENTFUL_PAINT_MS'),
      'Field CLS': cruxMetric(psi, 'CUMULATIVE_LAYOUT_SHIFT_SCORE'),
      'Field FCP': cruxMetric(psi, 'FIRST_CONTENTFUL_PAINT_MS'),
      'Field INP': cruxMetric(psi, 'INTERACTION_TO_NEXT_PAINT'),
      'Largest Contentful Paint': auditValue(psi, 'largest-contentful-paint'),
      'Maximum potential FID (lab)': auditValue(psi, 'max-potential-fid'),
      'Cumulative Layout Shift': auditValue(psi, 'cumulative-layout-shift'),
      'First Contentful Paint': auditValue(psi, 'first-contentful-paint'),
      'Server response time (Lighthouse lab)': auditValue(psi, 'server-response-time'),
      'Total Blocking Time': auditValue(psi, 'total-blocking-time'),
      'Speed Index': auditValue(psi, 'speed-index'),
      Interactive: auditValue(psi, 'interactive'),
      Requests: auditValue(psi, 'network-requests'),
      'Transfer size': auditValue(psi, 'total-byte-weight'),
      'Worker fetch and body read': http?.bytes != null ? `${http.durationMs} ms` : null,
      'Decoded HTTP response body bytes': http?.bytes,
      'Anchor elements with href': html?.anchors,
      'Image elements': html?.images,
      'Images declaring lazy loading': html?.lazyImages,
      'Script elements': html?.scripts,
      'Scripts declaring async or defer': html?.asyncScripts,
      'Stylesheet link elements': html?.stylesheets,
      'Preload link elements': html?.preloads,
      'Preconnect link elements': html?.preconnects
    }),
    accessibilityAnalysis: pair({
      'Lighthouse source': psi ? `PageSpeed Insights ${psi.strategy}` : null,
      'Accessibility score': scores.accessibility != null ? `${scores.accessibility}/100` : null,
      'Main landmark audit': auditValue(psi, 'landmark-one-main'),
      'Image alt attribute audit': auditValue(psi, 'image-alt'),
      'Color contrast audit': auditValue(psi, 'color-contrast'),
      'Heading hierarchy audit': auditValue(psi, 'heading-order'),
      'Form label audit': auditValue(psi, 'label'),
      'HTML lang attribute': html?.lang,
      'Heading elements': html?.headings,
      'H1 elements': html?.h1,
      'Image elements': html?.images,
      'Image elements with an alt attribute': html?.imagesWithAlt,
      'Input, select, and textarea elements': html?.formControls,
      'Form elements': html?.forms
    }),
    networkInfo,
    linkAnalysis: pair({
      'Anchor elements with href': html?.anchors,
      'Same-origin HTTP(S) links': html?.sameOrigin,
      'Other-origin HTTP(S) links': html?.otherOrigin,
      'Anchor elements with rel=nofollow': html?.nofollow,
      'Distinct hostnames in other-origin links': html?.outboundHosts,
      'Canonical link href': html?.canonical,
      'Hreflang link elements': html?.hreflang
    }),
    securityTxtDetail: pair({
      'HTTP status': securityTxt?.status,
      Location: `https://${domain}/.well-known/security.txt`,
      Contact: securityTxtBody?.match(/^Contact:\s*(.+)$/im)?.[1],
      Expires: securityTxtBody?.match(/^Expires:\s*(.+)$/im)?.[1],
      Encryption: securityTxtBody?.match(/^Encryption:\s*(.+)$/im)?.[1],
      Policy: securityTxtBody?.match(/^Policy:\s*(.+)$/im)?.[1],
      'Preferred languages': securityTxtBody?.match(/^Preferred-Languages:\s*(.+)$/im)?.[1],
      'Final URL': securityTxt?.url
    }),
    dnsPropagation: [
      { server: 'Cloudflare DoH', v4: dnsUnavailable.includes('A') ? null : dns.A, v6: dnsUnavailable.includes('AAAA') ? null : dns.AAAA },
      { server: 'Google Public DNS', v4: googleV4, v6: googleV6 }
    ]
  };

  return report;
}
