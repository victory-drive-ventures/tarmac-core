// SPDX-License-Identifier: Apache-2.0
/**
 * CRL-Lite: an offline, signed Bloom-filter revocation list.
 *
 * A registry publishes one small static file listing every revoked
 * identifier (Visa jti, issuer or device kid, licence id, bundle digest)
 * as bits in a Bloom filter. Clients check membership offline, with no
 * per-check lookup and nothing about the checked id leaving the device.
 *
 *   positions  SHA-256(salt ":" id) -> h1, h2; bit_i = (h1 + i*h2) mod m
 *   exceptions SHA-256 hex of known-valid ids that collide with the filter
 *              (a one-level cascade, as in CRLite): the generator tests the
 *              known-valid universe it was given and lists every false
 *              positive, so those ids are not reported revoked.
 *   signature  ES256 over the canonical filter by the registry key; a seq
 *              that only grows stops rollback to an older list.
 *
 * Fail-closed: an id not in `exceptions` whose bits are all set is
 * revoked, and a list past nextUpdate (+ grace) does not verify.
 */

import { base64UrlDecode, base64UrlEncode, canonicalStringify, jwkThumbprint, sha256Hex, signText, verifyText, type SigningIdentity } from "../../crypto";

export const CRL_LITE_FORMAT = "tarmac.crl-lite/v1";

export interface CrlLiteFilter {
	readonly format: typeof CRL_LITE_FORMAT;
	/** Monotonic list number. */
	readonly seq: number;
	/** Seconds since epoch. */
	readonly issuedAt: number;
	readonly nextUpdate: number;
	readonly m: number;
	readonly k: number;
	readonly salt: string;
	/** base64url of ceil(m/8) bytes. */
	readonly bits: string;
	/** SHA-256 hex of known-valid ids that would otherwise match. Sorted. */
	readonly exceptions: readonly string[];
	readonly count: number;
}

export interface SignedCrlLite {
	readonly filter: CrlLiteFilter;
	readonly kid: string;
	readonly publicKeyJwk: JsonWebKey;
	readonly sig: string;
}

const encoder = new TextEncoder();

async function positions(id: string, salt: string, m: number, k: number): Promise<number[]> {
	const d = new DataView(await crypto.subtle.digest("SHA-256", encoder.encode(`${salt}:${id}`)));
	const h1 = d.getUint32(0);
	const h2 = (d.getUint32(4) | 1) >>> 0;
	const out: number[] = [];
	for (let i = 0; i < k; i++) out.push(Number((BigInt(h1) + BigInt(i) * BigInt(h2)) % BigInt(m)));
	return out;
}

function testBits(bits: Uint8Array, pos: readonly number[]): boolean {
	return pos.every((p) => (bits[p >> 3]! & (1 << (p & 7))) !== 0);
}

export interface BuildCrlLiteOptions {
	readonly revoked: readonly string[];
	/** Ids known to be valid; collisions with these become exceptions. */
	readonly knownValid?: readonly string[];
	/** Target false-positive rate before exceptions. Default 0.001. */
	readonly fpRate?: number;
	readonly seq: number;
	readonly issuedAt: number;
	readonly nextUpdate: number;
	readonly salt?: string;
}

/** Sizes and fills a filter: m = -n ln p / (ln 2)^2, k = (m/n) ln 2. */
export async function buildCrlLite(options: BuildCrlLiteOptions): Promise<CrlLiteFilter> {
	const revoked = [...new Set(options.revoked)];
	const n = Math.max(1, revoked.length);
	const p = Math.min(Math.max(options.fpRate ?? 0.001, 1e-9), 0.5);
	const m = Math.max(64, Math.ceil((-n * Math.log(p)) / Math.LN2 ** 2));
	const k = Math.max(1, Math.round((m / n) * Math.LN2));
	const salt = options.salt ?? base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
	const bits = new Uint8Array(Math.ceil(m / 8));
	for (const id of revoked) for (const pos of await positions(id, salt, m, k)) bits[pos >> 3]! |= 1 << (pos & 7);
	const revokedSet = new Set(revoked);
	const exceptions: string[] = [];
	for (const id of new Set(options.knownValid ?? [])) {
		if (revokedSet.has(id)) continue;
		if (testBits(bits, await positions(id, salt, m, k))) exceptions.push(await sha256Hex(id));
	}
	exceptions.sort();
	return {
		format: CRL_LITE_FORMAT,
		seq: options.seq,
		issuedAt: options.issuedAt,
		nextUpdate: options.nextUpdate,
		m,
		k,
		salt,
		bits: base64UrlEncode(bits),
		exceptions,
		count: revoked.length,
	};
}

export async function signCrlLite(filter: CrlLiteFilter, identity: SigningIdentity): Promise<SignedCrlLite> {
	return { filter, kid: identity.kid, publicKeyJwk: identity.publicKeyJwk, sig: await signText(identity, canonicalStringify(filter)) };
}

export type CrlLiteCode = "crl_ok" | "crl_malformed" | "crl_untrusted_key" | "crl_bad_signature" | "crl_stale" | "crl_rollback";

export interface CrlLiteVerifyOptions {
	readonly trustedKids: ReadonlySet<string>;
	/** Seconds since epoch. */
	readonly now: number;
	/** Seconds a list may be used past nextUpdate. Default 0. */
	readonly graceSec?: number;
	/** The seq of the list currently held; a lower seq is a rollback. */
	readonly minSeq?: number;
}

export type CrlLiteVerification = { readonly ok: true; readonly code: "crl_ok"; readonly check: CrlLiteCheck } | { readonly ok: false; readonly code: Exclude<CrlLiteCode, "crl_ok"> };

function wellFormed(f: unknown): f is CrlLiteFilter {
	const x = f as CrlLiteFilter | null;
	return (
		!!x &&
		x.format === CRL_LITE_FORMAT &&
		Number.isInteger(x.seq) &&
		Number.isInteger(x.m) &&
		x.m > 0 &&
		Number.isInteger(x.k) &&
		x.k > 0 &&
		x.k <= 64 &&
		typeof x.salt === "string" &&
		typeof x.bits === "string" &&
		Array.isArray(x.exceptions) &&
		typeof x.nextUpdate === "number"
	);
}

export async function verifyCrlLite(raw: unknown, options: CrlLiteVerifyOptions): Promise<CrlLiteVerification> {
	const s = raw as SignedCrlLite | null;
	if (!s || !wellFormed(s.filter) || typeof s.sig !== "string" || !s.publicKeyJwk) return { ok: false, code: "crl_malformed" };
	if (base64UrlDecode(s.filter.bits).length !== Math.ceil(s.filter.m / 8)) return { ok: false, code: "crl_malformed" };
	const kid = await jwkThumbprint(s.publicKeyJwk);
	if (kid !== s.kid || !options.trustedKids.has(kid)) return { ok: false, code: "crl_untrusted_key" };
	if (!(await verifyText(s.publicKeyJwk, canonicalStringify(s.filter), s.sig))) return { ok: false, code: "crl_bad_signature" };
	if (options.minSeq !== undefined && s.filter.seq < options.minSeq) return { ok: false, code: "crl_rollback" };
	if (options.now > s.filter.nextUpdate + (options.graceSec ?? 0)) return { ok: false, code: "crl_stale" };
	return { ok: true, code: "crl_ok", check: crlLiteCheck(s.filter) };
}

export interface CrlLiteCheck {
	readonly seq: number;
	readonly count: number;
	isRevoked(id: string): Promise<boolean>;
}

/** Membership test over a filter that already verified. */
export function crlLiteCheck(filter: CrlLiteFilter): CrlLiteCheck {
	const bits = base64UrlDecode(filter.bits);
	const exceptions = new Set(filter.exceptions);
	return {
		seq: filter.seq,
		count: filter.count,
		isRevoked: async (id) => {
			if (!testBits(bits, await positions(id, filter.salt, filter.m, filter.k))) return false;
			return !exceptions.has(await sha256Hex(id));
		},
	};
}

export interface CrlLiteSource {
	/** The signed list, e.g. <edge>/crl-lite.json. Transport is host-supplied. */
	crl(): Promise<unknown>;
}

/** One stateless poll of a CRL-Lite list: fetch through the host's source, then verify. */
export async function pollCrlLite(source: CrlLiteSource, options: CrlLiteVerifyOptions): Promise<CrlLiteVerification | { readonly ok: false; readonly code: "crl_source_error"; readonly message: string }> {
	let raw: unknown;
	try {
		raw = await source.crl();
	} catch (error) {
		return { ok: false, code: "crl_source_error", message: error instanceof Error ? error.message : String(error) };
	}
	return verifyCrlLite(raw, options);
}
