// SPDX-License-Identifier: Apache-2.0
/**
 * Canonical JSON, SHA-256, and non-extractable ECDSA P-256 primitives.
 *
 * Matches airlock-protocol's src/lib/crypto.ts: sorted-key canonical JSON, SHA-256
 * hex digests, RFC 7638 JWK thumbprints as the wire `kid`, and signing keys
 * generated with `extractable: false`. WebCrypto only governs extractability
 * of the *private* half; the public half is always exportable, which is what
 * lets every receipt carry its verifying key.
 *
 * Works unchanged in a dedicated worker, the main thread, and Node >= 20.
 */

export const ECDSA_P256: EcKeyGenParams = { name: "ECDSA", namedCurve: "P-256" };
export const ES256: EcdsaParams = { name: "ECDSA", hash: "SHA-256" };

const encoder = new TextEncoder();

/** Deterministic JSON: object keys sorted recursively; `undefined` members dropped. */
export function canonicalStringify(value: unknown): string {
	return JSON.stringify(canonicalize(value));
}

function canonicalize(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(canonicalize);
	if (value !== null && typeof value === "object") {
		const out: Record<string, unknown> = {};
		for (const key of Object.keys(value as Record<string, unknown>).sort()) {
			const v = (value as Record<string, unknown>)[key];
			if (v !== undefined) out[key] = canonicalize(v);
		}
		return out;
	}
	return value;
}

export async function sha256Hex(input: string | BufferSource): Promise<string> {
	const bytes = typeof input === "string" ? encoder.encode(input) : input;
	const digest = await crypto.subtle.digest("SHA-256", bytes);
	return bytesToHex(new Uint8Array(digest));
}

export function bytesToHex(bytes: Uint8Array): string {
	let out = "";
	for (const b of bytes) out += b.toString(16).padStart(2, "0");
	return out;
}

export function base64UrlEncode(bytes: ArrayBuffer | Uint8Array): string {
	const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
	let binary = "";
	for (const b of view) binary += String.fromCharCode(b);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
	const standard = value.replace(/-/g, "+").replace(/_/g, "/");
	const padded = standard + "=".repeat((4 - (standard.length % 4)) % 4);
	const binary = atob(padded);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
	return out;
}

/** RFC 7638 thumbprint over the required EC members {crv,kty,x,y}, base64url. */
export async function jwkThumbprint(jwk: JsonWebKey): Promise<string> {
	const required = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
	const digest = await crypto.subtle.digest("SHA-256", encoder.encode(JSON.stringify(required)));
	return base64UrlEncode(digest);
}

/** Only the public EC members: never let a private scalar ride along. */
export function publicOnlyJwk(jwk: JsonWebKey): JsonWebKey {
	return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

export interface SigningIdentity {
	readonly privateKey: CryptoKey;
	readonly publicKeyJwk: JsonWebKey;
	readonly kid: string;
}

/** Generates a P-256 signing pair whose private key can never be exported. */
export async function generateSigningKeyPair(): Promise<CryptoKeyPair> {
	return crypto.subtle.generateKey(ECDSA_P256, false, ["sign", "verify"]);
}

export async function identityFromKeyPair(pair: CryptoKeyPair): Promise<SigningIdentity> {
	if (pair.privateKey.extractable) {
		throw new Error("Refusing an extractable signing key: Tarmac signing keys must be non-extractable.");
	}
	const publicKeyJwk = publicOnlyJwk(await crypto.subtle.exportKey("jwk", pair.publicKey));
	return { privateKey: pair.privateKey, publicKeyJwk, kid: await jwkThumbprint(publicKeyJwk) };
}

export async function createSigningIdentity(): Promise<SigningIdentity> {
	return identityFromKeyPair(await generateSigningKeyPair());
}

export async function signText(identity: SigningIdentity, text: string): Promise<string> {
	const sig = await crypto.subtle.sign(ES256, identity.privateKey, encoder.encode(text));
	return base64UrlEncode(sig);
}

export async function verifyText(publicKeyJwk: JsonWebKey, text: string, signatureB64Url: string): Promise<boolean> {
	try {
		const key = await crypto.subtle.importKey("jwk", publicOnlyJwk(publicKeyJwk), ECDSA_P256, false, ["verify"]);
		return await crypto.subtle.verify(ES256, key, base64UrlDecode(signatureB64Url), encoder.encode(text));
	} catch {
		return false;
	}
}

/** ES256 over raw bytes; the signature is IEEE P1363 (r‖s), as in JWS. */
export async function signBytes(identity: SigningIdentity, bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
	return new Uint8Array(await crypto.subtle.sign(ES256, identity.privateKey, bytes));
}

export async function verifyBytes(publicKeyJwk: JsonWebKey, bytes: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>): Promise<boolean> {
	try {
		const key = await crypto.subtle.importKey("jwk", publicOnlyJwk(publicKeyJwk), ECDSA_P256, false, ["verify"]);
		return await crypto.subtle.verify(ES256, key, signature, bytes);
	} catch {
		return false;
	}
}

/** Standard (padded) base64, as DSSE envelopes use. */
export function base64Encode(bytes: Uint8Array): string {
	let binary = "";
	for (const b of bytes) binary += String.fromCharCode(b);
	return btoa(binary);
}

export function base64Decode(value: string): Uint8Array<ArrayBuffer> {
	const binary = atob(value);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
	return out;
}

/** Display-only truncation of a `kid`; never compare on it. */
export function shortKid(kid: string): string {
	return kid.slice(0, 12);
}
