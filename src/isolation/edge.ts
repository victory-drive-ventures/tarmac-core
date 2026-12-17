// SPDX-License-Identifier: Apache-2.0
/**
 * Edge middleware (Cloudflare Workers / Pages Functions, Deno Deploy, Vercel
 * Edge, any WinterCG runtime): wraps a static-asset handler and stamps the
 * isolation headers onto every response. Stateless; adds no data-path compute.
 *
 *   export default { fetch: withIsolation((req, env) => env.ASSETS.fetch(req)) };
 */

import { isolationHeadersFor, type IsolationOptions } from "./headers";

export type EdgeHandler<Env = unknown> = (request: Request, env: Env) => Response | Promise<Response>;

export function withIsolation<Env = unknown>(next: EdgeHandler<Env>, options: IsolationOptions = { csp: true }): EdgeHandler<Env> {
	return async (request, env) => {
		const upstream = await next(request, env);
		const response = new Response(upstream.body, upstream);
		const { pathname } = new URL(request.url);
		for (const [k, v] of Object.entries(isolationHeadersFor(pathname, options))) response.headers.set(k, v);
		return response;
	};
}

export { isolationHeadersFor, renderHeadersFile, ISOLATION_HEADERS, HOST_CSP, GUEST_CSP } from "./headers";
