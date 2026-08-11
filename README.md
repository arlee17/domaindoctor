# Domain Doctor

Open-source domain analysis tool that generates comprehensive technical intelligence reports. Enter a domain and get instant insights into DNS, security, mail policies, performance, and infrastructure.

## Features

- DNS record analysis (A, AAAA, NS, MX, TXT, SOA, CNAME, SRV, CAA)
- Subdomain discovery via DNS
- Mail authentication checks (SPF, DKIM, DMARC, MTA-STS, TLS-RPT)
- SSL/TLS analysis (crt.sh, SSL Labs)
- HTTP security headers audit
- PageSpeed / Lighthouse performance metrics
- WHOIS / RDAP domain lookup
- Threat intelligence (URLhaus)
- Mozilla HTTP Observatory integration
- TCP port scanning
- Cookie analysis and privacy compliance
- Social and meta tags (Open Graph, Twitter Cards)
- robots.txt and sitemap analysis
- DNSSEC validation
- WAF / firewall detection
- Carbon footprint estimation
- Accessibility analysis
- DNS propagation across public resolvers

## Tech Stack

- [Astro](https://astro.build/) (SSR)
- [Cloudflare Workers](https://workers.cloudflare.com/)
- [Tailwind CSS](https://tailwindcss.com/)
- TypeScript

## Getting Started

### Prerequisites

- [Node.js](https://nodejs.org/) 18+
- [pnpm](https://pnpm.io/)

### Installation

```bash
pnpm install
```

### Development

```bash
pnpm run dev
```

### Build

```bash
pnpm run build
```

### Preview

```bash
pnpm run preview
```

## Configuration

Copy the example environment file and fill in your keys:

```bash
cp .dev.vars.example .dev.vars
```

| Variable | Description | Default |
|---|---|---|
| `PAGESPEED_API_KEY` | Google PageSpeed Insights API key | - |
| `PAGESPEED_TIMEOUT_MS` | Timeout for PageSpeed requests | 70000 |
| `PAGESPEED_RUN_DESKTOP` | Run desktop Lighthouse audit | false |
| `DOMAIN_ANALYSIS_DEPTH` | `balanced` or `full` | balanced |
| `SUBDOMAIN_PROBE_LIMIT` | Max subdomains to probe | 6 |
| `DKIM_SELECTORS` | Comma-separated DKIM selectors | default,google |
| `WORKER_TCP_SCAN` | Enable TCP port scanning | false |
| `TCP_SCAN_LIMIT` | Max ports to scan | 6 |
| `TCP_SCAN_TIMEOUT_MS` | TCP probe timeout | 1200 |
| `TCP_SCAN_PORTS` | Ports to scan | 80,443,22,21,3306,5432 |

## Deployment

The project is configured for Cloudflare Workers via Wrangler:

```bash
pnpm run build
pnpm run cf:deploy
```

## License

[MIT](LICENSE)
