// SPDX-License-Identifier: Apache-2.0
/**
 * Visa: ephemeral, time-bound just-in-time capability tokens, sender-
 * constrained by DPoP (RFC 9449) proof-of-possession on ECDSA P-256.
 *
 *   Visa token   compact JWS, typ "visa+jwt", ES256, signed by an issuer key.
 *                Claims: iss (issuer kid), sub, scope[], iat, nbf, exp, jti,
 *                cnf.jkt = RFC 7638 thumbprint of the holder's DPoP key.
 *   DPoP proof   compact JWS, typ "dpop+jwt", ES256, header carries the
 *                holder's public JWK. Claims: jti, htm, htu, iat, ath =
 *                base64url(SHA-256(visa token)).
 *
 * A Visa is only honoured together with a fresh DPoP proof whose key
 * thumbprint equals cnf.jkt and whose ath binds this exact token. A stolen
 * token without the non-extractable private key is useless, and a stolen
 * proof is single-use (jti replay cache) and bound to one method + URI.
 * Lifetimes are short by design: the issuer refuses a TTL over maxTtlSec.
 */

import { base64UrlDecode, base64UrlEncode, jwkThumbprint, publicOnlyJwk, signText, verifyText, type SigningIdentity } from "../crypto";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const VISA_TYP = "visa+jwt";
export const DPOP_TYP = "dpop+jwt";
/** Default and hard ceiling for Visa lifetimes, in seconds. */
export const VISA_DEFAULT_TTL_SEC = 120;
export const VISA_MAX_TTL_SEC = 900;

export interface JwsHeader {
	readonly alg: "ES256";
	readonly typ: string;
	readonly kid?: string;
	readonly jwk?: JsonWebKey;
}

export interface VisaClaims {
	readonly iss: string;
	readonly sub: string;
	readonly scope: readonly string[];
	readonly iat: number;
	readonly nbf: number;
	readonly exp: number;
	readonly jti: string;
	readonly cnf: { readonly jkt: string };
}

export interface DpopClaims {
	readonly jti: string;
	readonly htm: string;
	readonly htu: string;
	readonly iat: number;
	readonly ath?: string;
}

function b64json(value: unknown): string {
	return base64UrlEncode(encoder.encode(JSON.stringify(value)));
}

function randomJti(): string {
	return base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

async function signJws(identity: SigningIdentity, header: JwsHeader, claims: unknown): Promise<string> {
	const input = `${b64json(header)}.${b64json(claims)}`;
	return `${input}.${await signText(identity, input)}`;
}

interface ParsedJws<T> {
	readonly header: JwsHeader;
	readonly claims: T;
	readonly signingInput: string;
	readonly sig: string;
}

function parseJws<T>(token: unknown): ParsedJws<T> | null {
	if (typeof token !== "string" || token.length > 8192) return null;
	const parts = token.split(".");
	if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) return null;
	try {
		const header = JSON.parse(decoder.decode(base64UrlDecode(parts[0]!))) as JwsHeader;
		const claims = JSON.parse(decoder.decode(base64UrlDecode(parts[1]!))) as T;
		if (!header || typeof header !== "object" || !claims || typeof claims !== "object") return null;
		return { header, claims, signingInput: `${parts[0]}.${parts[1]}`, sig: parts[2]! };
	} catch {
		return null;
	}
}

/** base64url(SHA-256(ASCII token)), the DPoP `ath` claim. */
export async function accessTokenHash(token: string): Promise<string> {
	return base64UrlEncode(await crypto.subtle.digest("SHA-256", encoder.encode(token)));
}

/** Normalizes an htu for comparison: no query or fragment (RFC 9449 §4.3). */
export function normalizeHtu(uri: string): string {
	const u = new URL(uri);
	return `${u.protocol}//${u.host}${u.pathname}`;
}

// ------------------------------------------------------------------ replay

/** Remembers DPoP jti values until they could no longer be accepted anyway. */
export class ReplayCache {
	readonly #seen = new Map<string, number>();
	readonly #windowSec: number;
	constructor(windowSec = 300) {
		this.#windowSec = windowSec;
	}

	/** True the first time a jti is seen inside the window; false on replay. */
	claim(jti: string, nowSec: number): boolean {
		for (const [k, at] of this.#seen) if (at + this.#windowSec < nowSec) this.#seen.delete(k);
		if (this.#seen.has(jti)) return false;
		this.#seen.set(jti, nowSec);
		return true;
	}

	get size(): number {
		return this.#seen.size;
	}
}

// ------------------------------------------------------------------ issue

export interface VisaRequest {
	readonly sub: string;
	readonly scope: readonly string[];
	/** RFC 7638 thumbprint of the holder's DPoP public key. */
	readonly jkt: string;
	readonly ttlSec?: number;
	readonly nowSec?: number;
}

export interface IssueOptions {
	readonly maxTtlSec?: number;
}

export async function issueVisa(issuer: SigningIdentity, request: VisaRequest, options: IssueOptions = {}): Promise<string> {
	const ttl = request.ttlSec ?? VISA_DEFAULT_TTL_SEC;
	const ceiling = Math.min(options.maxTtlSec ?? VISA_MAX_TTL_SEC, VISA_MAX_TTL_SEC);
	if (!Number.isInteger(ttl) || ttl <= 0 || ttl > ceiling) throw new Error(`visa: ttl ${ttl}s outside (0, ${ceiling}]`);
	if (request.scope.length === 0) throw new Error("visa: a Visa must name at least one scope");
	if (!/^[A-Za-z0-9_-]{43}$/.test(request.jkt)) throw new Error("visa: jkt must be an RFC 7638 SHA-256 thumbprint");
	const now = request.nowSec ?? Math.floor(Date.now() / 1000);
	const claims: VisaClaims = {
		iss: issuer.kid,
		sub: request.sub,
		scope: [...new Set(request.scope)].sort(),
		iat: now,
		nbf: now,
		exp: now + ttl,
		jti: randomJti(),
		cnf: { jkt: request.jkt },
	};
	return signJws(issuer, { alg: "ES256", typ: VISA_TYP, kid: issuer.kid }, claims);
}

export interface DpopProofRequest {
	readonly htm: string;
	readonly htu: string;
	/** The Visa this proof presents; sets `ath`. */
	readonly accessToken?: string;
	readonly nowSec?: number;
	readonly jti?: string;
}

/** Signs a DPoP proof with the holder's non-extractable key. */
export async function createDpopProof(holder: SigningIdentity, request: DpopProofRequest): Promise<string> {
	const claims: DpopClaims = {
		jti: request.jti ?? randomJti(),
		htm: request.htm.toUpperCase(),
		htu: normalizeHtu(request.htu),
		iat: request.nowSec ?? Math.floor(Date.now() / 1000),
		...(request.accessToken ? { ath: await accessTokenHash(request.accessToken) } : {}),
	};
	return signJws(holder, { alg: "ES256", typ: DPOP_TYP, jwk: publicOnlyJwk(holder.publicKeyJwk) }, claims);
}

// ------------------------------------------------------------------ verify

export type VisaVerification =
	| { readonly ok: true; readonly claims: VisaClaims }
	| { readonly ok: false; readonly code: string; readonly reason: string };

const fail = (code: string, reason: string) => ({ ok: false as const, code, reason });

export interface VerifyVisaOptions {
	/** Pinned issuer keys by kid. */
	readonly issuers: ReadonlyMap<string, JsonWebKey>;
	readonly nowSec?: number;
	/** Allowed clock skew, seconds. */
	readonly leewaySec?: number;
}

export async function verifyVisa(token: unknown, options: VerifyVisaOptions): Promise<VisaVerification> {
	const jws = parseJws<VisaClaims>(token);
	if (!jws) return fail("visa_malformed", "Visa is not a compact JWS");
	const { header, claims } = jws;
	if (header.alg !== "ES256" || header.typ !== VISA_TYP || typeof header.kid !== "string") return fail("visa_bad_header", "Visa header must be ES256 / visa+jwt with a kid");
	const jwk = options.issuers.get(header.kid);
	if (!jwk) return fail("visa_untrusted_issuer", "Visa issuer key is not pinned");
	if (!(await verifyText(publicOnlyJwk(jwk), jws.signingInput, jws.sig))) return fail("visa_bad_signature", "Visa signature does not verify");
	if (
		claims.iss !== header.kid ||
		typeof claims.sub !== "string" ||
		!Array.isArray(claims.scope) ||
		!claims.scope.every((s) => typeof s === "string") ||
		![claims.iat, claims.nbf, claims.exp].every(Number.isInteger) ||
		typeof claims.jti !== "string" ||
		typeof claims.cnf?.jkt !== "string"
	) {
		return fail("visa_malformed_claims", "Visa claims failed shape validation");
	}
	if (claims.exp - claims.iat > VISA_MAX_TTL_SEC) return fail("visa_ttl_exceeded", "Visa lifetime exceeds the JIT ceiling");
	const now = options.nowSec ?? Math.floor(Date.now() / 1000);
	const leeway = options.leewaySec ?? 5;
	if (now + leeway < claims.nbf) return fail("visa_not_yet_valid", "Visa is not yet valid");
	if (now - leeway >= claims.exp) return fail("visa_expired", "Visa has expired");
	return { ok: true, claims };
}

export type DpopVerification =
	| { readonly ok: true; readonly jkt: string; readonly claims: DpopClaims }
	| { readonly ok: false; readonly code: string; readonly reason: string };

export interface VerifyDpopOptions {
	readonly htm: string;
	readonly htu: string;
	/** When given, the proof's ath must bind this token. */
	readonly accessToken?: string;
	readonly replay: ReplayCache;
	readonly nowSec?: number;
	/** Maximum proof age, seconds. */
	readonly maxAgeSec?: number;
	readonly leewaySec?: number;
}

export async function verifyDpopProof(proof: unknown, options: VerifyDpopOptions): Promise<DpopVerification> {
	const jws = parseJws<DpopClaims>(proof);
	if (!jws) return fail("dpop_malformed", "DPoP proof is not a compact JWS");
	const { header, claims } = jws;
	if (header.alg !== "ES256" || header.typ !== DPOP_TYP || !header.jwk || typeof header.jwk !== "object") {
		return fail("dpop_bad_header", "DPoP header must be ES256 / dpop+jwt with a jwk");
	}
	if ("d" in header.jwk) return fail("dpop_private_key", "DPoP header carries private key material");
	if (header.jwk.kty !== "EC" || header.jwk.crv !== "P-256") return fail("dpop_bad_key", "DPoP key must be EC P-256");
	if (!(await verifyText(publicOnlyJwk(header.jwk), jws.signingInput, jws.sig))) return fail("dpop_bad_signature", "DPoP signature does not verify");
	if (typeof claims.jti !== "string" || typeof claims.htm !== "string" || typeof claims.htu !== "string" || !Number.isInteger(claims.iat)) {
		return fail("dpop_malformed_claims", "DPoP claims failed shape validation");
	}
	if (claims.htm !== options.htm.toUpperCase()) return fail("dpop_htm_mismatch", "DPoP htm does not match the request method");
	let htu: string;
	try {
		htu = normalizeHtu(options.htu);
	} catch {
		return fail("dpop_htu_mismatch", "request URI is not absolute");
	}
	if (claims.htu !== htu) return fail("dpop_htu_mismatch", "DPoP htu does not match the request URI");
	const now = options.nowSec ?? Math.floor(Date.now() / 1000);
	const leeway = options.leewaySec ?? 5;
	if (claims.iat > now + leeway) return fail("dpop_future_iat", "DPoP proof is issued in the future");
	if (now - claims.iat > (options.maxAgeSec ?? 60)) return fail("dpop_stale", "DPoP proof is too old");
	if (options.accessToken !== undefined && claims.ath !== (await accessTokenHash(options.accessToken))) {
		return fail("dpop_ath_mismatch", "DPoP ath does not bind the presented Visa");
	}
	if (!options.replay.claim(claims.jti, now)) return fail("dpop_replay", "DPoP proof jti was already used");
	return { ok: true, jkt: await jwkThumbprint(header.jwk), claims };
}

// ------------------------------------------------------------------ bind

export type BoundVisa =
	| { readonly ok: true; readonly visa: VisaClaims; readonly jkt: string }
	| { readonly ok: false; readonly code: string; readonly reason: string };

export interface PresentVisaOptions extends Omit<VerifyVisaOptions, "nowSec">, Omit<VerifyDpopOptions, "accessToken"> {}

/** Visa + DPoP together: the only way a Visa is honoured. */
export async function presentVisa(token: string, proof: string, options: PresentVisaOptions): Promise<BoundVisa> {
	const visa = await verifyVisa(token, { issuers: options.issuers, nowSec: options.nowSec, leewaySec: options.leewaySec });
	if (!visa.ok) return visa;
	const dpop = await verifyDpopProof(proof, { ...options, accessToken: token });
	if (!dpop.ok) return dpop;
	if (dpop.jkt !== visa.claims.cnf.jkt) return fail("dpop_key_mismatch", "DPoP key is not the key this Visa is bound to");
	return { ok: true, visa: visa.claims, jkt: dpop.jkt };
}

/** Scope grammar: "tool:<name>" or "action:<class>". There is no wildcard. */
export function visaCovers(visa: VisaClaims, tool: string, action: string): boolean {
	return visa.scope.includes(`tool:${tool}`) || visa.scope.includes(`action:${action}`);
}
