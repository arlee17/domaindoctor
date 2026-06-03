import type { APIRoute } from 'astro';
import { env } from 'cloudflare:workers';
import { analyzeDomain, isValidDomain } from '../../lib/analyze-domain';

export const prerender = false;

function normalizeDomain(value: string) {
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .split('/')[0]
    .split('?')[0];
}

export const POST: APIRoute = async ({ request }) => {
  let body: { domain?: string };
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const domain = normalizeDomain(body.domain || '');
  if (!isValidDomain(domain)) {
    return Response.json({ error: 'Enter a valid domain, for example domain.com' }, { status: 400 });
  }

  try {
    const report = await analyzeDomain(domain, env as Record<string, string | undefined>);
    return Response.json(report, {
      headers: {
        'Cache-Control': 'no-store'
      }
    });
  } catch (error) {
    return Response.json(
      { error: error instanceof Error ? error.message : 'Domain analysis failed' },
      { status: 500 }
    );
  }
};
