// SPDX-License-Identifier: Apache-2.0
/**
 * Cross-origin isolation headers, as one source of truth for the Vite
 * dev/preview middleware, the edge middleware, and the static `_headers`
 * file. Ported from ../airlock-protocol/public/_headers.
 *
 * COOP same-origin + COEP require-corp make `crossOriginIsolated === true`
 * (SharedArrayBuffer, high-resolution timers for sub-millisecond latency
 * measurement). Every subresource is same-origin and carries CORP
 * same-origin -- except the guest frame's own assets, which are fetched by
 * an opaque-origin sandboxed document and so must be CORP cross-origin.
 */

export const ISOLATION_HEADERS: Readonly<Record<string, string>> = {
	"Cross-Origin-Opener-Policy": "same-origin",
	"Cross-Origin-Embedder-Policy": "require-corp",
	"Cross-Origin-Resource-Policy": "same-origin",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=()",
};

/** Production CSP for the host app. No inline script, no remote origin;
 * 'wasm-unsafe-eval' is the narrow grant compiled Rego needs. */
export const HOST_CSP = [
	"default-src 'self'",
	"script-src 'self' 'wasm-unsafe-eval'",
	"worker-src 'self'",
	"style-src 'self' 'unsafe-inline'",
	"img-src 'self' data: blob:",
	"font-src 'self'",
	"connect-src 'self'",
	"frame-src 'self'",
	"object-src 'none'",
	"base-uri 'none'",
	"form-action 'none'",
	"frame-ancestors 'none'",
].join("; ");

/** Guest documents are sandboxed by CSP as well as by the iframe attribute,
 * so they stay sandboxed even if opened top-level. */
export const GUEST_CSP = [
	"default-src 'none'",
	"script-src 'self'",
	"style-src 'self'",
	"img-src data:",
	"frame-ancestors 'self'",
	"sandbox allow-scripts",
].join("; ");

export interface IsolationOptions {
	/** Path prefixes served to the opaque-origin guest frame. Default ["/guest/"]. */
	readonly guestPrefixes?: readonly string[];
	/** Attach Content-Security-Policy. Off for the Vite dev server, whose
	 * HMR client relies on inline script. */
	readonly csp?: boolean;
}

export function isolationHeadersFor(pathname: string, options: IsolationOptions = {}): Record<string, string> {
	const guest = (options.guestPrefixes ?? ["/guest/"]).some((p) => pathname.startsWith(p));
	const headers: Record<string, string> = { ...ISOLATION_HEADERS };
	if (guest) headers["Cross-Origin-Resource-Policy"] = "cross-origin";
	if (options.csp) headers["Content-Security-Policy"] = guest ? GUEST_CSP : HOST_CSP;
	return headers;
}

/** Renders a Netlify / Cloudflare Pages `_headers` file. */
export function renderHeadersFile(options: IsolationOptions = {}): string {
	const block = (path: string, headers: Record<string, string>) =>
		[path, ...Object.entries(headers).map(([k, v]) => `  ${k}: ${v}`)].join("\n");
	const guestPrefixes = options.guestPrefixes ?? ["/guest/"];
	return (
		[
			block("/*", isolationHeadersFor("/", { ...options, csp: options.csp ?? true })),
			...guestPrefixes.map((p) => block(`${p}*`, isolationHeadersFor(p, { ...options, csp: options.csp ?? true }))),
		].join("\n\n") + "\n"
	);
}
