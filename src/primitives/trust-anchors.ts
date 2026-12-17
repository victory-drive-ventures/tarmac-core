// SPDX-License-Identifier: Apache-2.0
/**
 * Trust-anchor pinning: SPKI SHA-256 pins for 127.0.0.1 services, policy-bundle
 * signers and enterprise TLS / mTLS roots, with CRL-Lite revocation of the
 * pinned keys. `decideTrustAnchor` mirrors policies/primitives/ca_trust_anchors.rego
 * (entrypoint tarmac/primitives/trust_anchors/decision).
 *
 * A pin is the lowercase hex SHA-256 of a certificate's DER
 * SubjectPublicKeyInfo (the value `openssl x509 -pubkey | openssl pkey
 * -pubin -outform der | sha256sum` prints). `spkiSha256FromCertificate`
 * extracts and hashes it from DER with no X.509 library. Installing a root in
 * the OS store never makes it trusted here: only a pin does.
 *
 * This module decides; it opens no socket. The host's TLS stack reports
 * the presented chain, and the host enforces the verdict.
 */

import { sha256Hex } from "../crypto";
import type { CrlLiteCheck } from "../internal/beacon/crl-lite";

export type TrustScope = "loopback" | "bundle" | "enterprise_tls";
export type TrustChannel = "stdio" | "tls" | "plain";
export type RootSource = "pinned" | "system" | "enterprise" | "user";

export interface TrustAnchorInput {
	readonly connection?: {
		readonly scope?: unknown;
		readonly host?: unknown;
		readonly channel?: unknown;
		readonly leaf_spki_sha256?: unknown;
		readonly root_spki_sha256?: unknown;
		readonly root_source?: unknown;
		readonly client_cert_presented?: unknown;
	};
	readonly pins?: unknown;
	readonly require_mtls?: unknown;
	readonly crl?: { readonly checked?: unknown; readonly fresh?: unknown; readonly revoked?: unknown };
	readonly grant?: { readonly kind?: unknown; readonly ttl_sec?: unknown; readonly crl_checked?: unknown; readonly crl_fresh?: unknown } | null;
}

export type TrustAnchorCode =
	| "ca_unknown_scope"
	| "ca_loopback_host"
	| "ca_plaintext"
	| "ca_stdio_not_loopback"
	| "ca_unpinned_root"
	| "ca_unpinned_leaf"
	| "ca_mtls_missing"
	| "ca_revocation_unchecked"
	| "ca_revoked"
	| "ca_grant_ttl"
	| "ca_grant_revocation_unchecked"
	| "ca_ok";

export interface TrustAnchorDecision {
	readonly allow: boolean;
	readonly status: "ALLOW" | "DENY";
	readonly reason_code: TrustAnchorCode;
}

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_TTL: Readonly<Record<string, number>> = { visa: 900, passport: 3600 };

export function decideTrustAnchor(i: TrustAnchorInput): TrustAnchorDecision {
	const r = (allow: boolean, reason_code: TrustAnchorCode): TrustAnchorDecision => ({ allow, status: allow ? "ALLOW" : "DENY", reason_code });
	const s = (v: unknown) => (typeof v === "string" ? v : "");
	const c = i?.connection ?? {};
	const scope = s(c.scope);
	const channel = s(c.channel);
	const pins = new Set(Array.isArray(i?.pins) ? (i.pins as unknown[]).filter((p): p is string => typeof p === "string" && HEX64.test(p)) : []);
	const leafPinned = pins.has(s(c.leaf_spki_sha256));
	const rootPinned = pins.has(s(c.root_spki_sha256));
	if (!["loopback", "bundle", "enterprise_tls"].includes(scope)) return r(false, "ca_unknown_scope");
	if (scope === "loopback" && s(c.host) !== "127.0.0.1") return r(false, "ca_loopback_host");
	if (scope !== "bundle" && channel !== "tls" && channel !== "stdio") return r(false, "ca_plaintext");
	if (channel === "stdio" && scope !== "loopback") return r(false, "ca_stdio_not_loopback");
	if (scope === "enterprise_tls" && !rootPinned) return r(false, "ca_unpinned_root");
	if (scope === "loopback" && channel === "tls" && s(c.root_source) !== "pinned" && !rootPinned) return r(false, "ca_unpinned_root");
	if ((scope === "loopback" || scope === "bundle") && channel !== "stdio" && !leafPinned) return r(false, "ca_unpinned_leaf");
	if (scope === "enterprise_tls" && i.require_mtls === true && c.client_cert_presented !== true) return r(false, "ca_mtls_missing");
	if (channel !== "stdio" && !(i.crl?.checked === true && i.crl?.fresh === true)) return r(false, "ca_revocation_unchecked");
	if (i.crl?.revoked === true) return r(false, "ca_revoked");
	const g = i.grant;
	if (g !== undefined && g !== null) {
		const kind = s(g.kind);
		const ttl = typeof g.ttl_sec === "number" ? g.ttl_sec : -1;
		if (!Object.hasOwn(MAX_TTL, kind) || ttl <= 0 || ttl > MAX_TTL[kind]!) return r(false, "ca_grant_ttl");
		if (!(g.crl_checked === true && g.crl_fresh === true)) return r(false, "ca_grant_revocation_unchecked");
	}
	return r(true, "ca_ok");
}

// ------------------------------------------------------------------ SPKI extraction

/** Reads one DER TLV header at `off`: tag, header length, content length. */
function tlv(der: Uint8Array, off: number): { tag: number; hdr: number; len: number } {
	if (off + 2 > der.length) throw new Error("spki: truncated DER");
	const tag = der[off]!;
	let len = der[off + 1]!;
	let hdr = 2;
	if (len & 0x80) {
		const n = len & 0x7f;
		if (n === 0 || n > 4 || off + 2 + n > der.length) throw new Error("spki: bad DER length");
		len = 0;
		for (let k = 0; k < n; k++) len = len * 256 + der[off + 2 + k]!;
		hdr = 2 + n;
	}
	if (off + hdr + len > der.length) throw new Error("spki: DER overruns its buffer");
	return { tag, hdr, len };
}

/** The DER SubjectPublicKeyInfo of an X.509 certificate (RFC 5280 §4.1). */
export function spkiFromCertificate(der: Uint8Array): Uint8Array<ArrayBuffer> {
	const cert = tlv(der, 0);
	if (cert.tag !== 0x30) throw new Error("spki: not a certificate");
	const tbs = tlv(der, cert.hdr);
	if (tbs.tag !== 0x30) throw new Error("spki: no tbsCertificate");
	let off = cert.hdr + tbs.hdr;
	const end = off + tbs.len;
	if (der[off] === 0xa0) off += tlv(der, off).hdr + tlv(der, off).len; // [0] version
	// serialNumber, signature, issuer, validity, subject
	for (let k = 0; k < 5; k++) {
		const t = tlv(der, off);
		off += t.hdr + t.len;
	}
	const spki = tlv(der, off);
	if (spki.tag !== 0x30 || off + spki.hdr + spki.len > end) throw new Error("spki: no subjectPublicKeyInfo");
	return der.slice(off, off + spki.hdr + spki.len);
}

export async function spkiSha256FromCertificate(der: Uint8Array): Promise<string> {
	return sha256Hex(new Uint8Array(spkiFromCertificate(der)));
}

/** PEM -> DER for the first CERTIFICATE block. */
export function pemToDer(pem: string): Uint8Array {
	const m = /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/.exec(pem);
	if (!m) throw new Error("spki: no CERTIFICATE block");
	return Uint8Array.from(atob(m[1]!.replace(/\s+/g, "")), (ch) => ch.charCodeAt(0));
}

/** Accepts a hex pin or an HPKP-style base64 `pin-sha256` value; returns lowercase hex. */
export function normalizePin(pin: string): string {
	const p = pin.trim();
	if (HEX64.test(p.toLowerCase())) return p.toLowerCase();
	const bytes = Uint8Array.from(atob(p.replace(/^sha256\//, "")), (ch) => ch.charCodeAt(0));
	if (bytes.length !== 32) throw new Error("spki: a pin is a 32-byte SHA-256");
	return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ------------------------------------------------------------------ registry

export interface PinnedService {
	readonly service: string;
	readonly scope: TrustScope;
	/** Loopback services: the port the service listens on, for the host's own checks. */
	readonly port?: number;
	readonly pins: readonly string[];
	readonly requireMtls?: boolean;
}

export interface PresentedChain {
	readonly channel: TrustChannel;
	readonly host: string;
	readonly leafSpkiSha256: string | null;
	readonly rootSpkiSha256: string | null;
	readonly rootSource: RootSource;
	readonly clientCertPresented?: boolean;
}

export interface GrantFacts {
	readonly kind: "passport" | "visa";
	readonly ttlSec: number;
	readonly crlChecked: boolean;
	readonly crlFresh: boolean;
}

export class TrustAnchorPinRegistry {
	readonly #services = new Map<string, PinnedService>();

	pin(entry: PinnedService): void {
		if (!entry.service) throw new Error("trust-anchors: service name required");
		if (entry.pins.length === 0) throw new Error("trust-anchors: at least one pin");
		this.#services.set(entry.service, { ...entry, pins: [...new Set(entry.pins.map(normalizePin))].sort() });
	}

	get(service: string): PinnedService | undefined {
		return this.#services.get(service);
	}

	list(): readonly PinnedService[] {
		return [...this.#services.values()].sort((a, b) => (a.service < b.service ? -1 : 1));
	}

	/**
	 * Builds the policy input for one connection. `crl` must come from a
	 * CRL-Lite list that already verified (verifyCrlLite); pass null when no
	 * fresh list is held, and the decision fails closed.
	 */
	async input(service: string, chain: PresentedChain, crl: CrlLiteCheck | null, grant?: GrantFacts): Promise<TrustAnchorInput> {
		const e = this.#services.get(service);
		const key = chain.leafSpkiSha256 ?? chain.rootSpkiSha256;
		const revoked = crl && key ? (await crl.isRevoked(`spki:${key}`)) || (chain.rootSpkiSha256 ? await crl.isRevoked(`spki:${chain.rootSpkiSha256}`) : false) : false;
		return {
			connection: {
				scope: e?.scope ?? "unknown",
				host: chain.host,
				channel: chain.channel,
				leaf_spki_sha256: chain.leafSpkiSha256 ?? "",
				root_spki_sha256: chain.rootSpkiSha256 ?? "",
				root_source: chain.rootSource,
				client_cert_presented: chain.clientCertPresented === true,
			},
			pins: e?.pins ?? [],
			require_mtls: e?.requireMtls === true,
			crl: { checked: crl !== null, fresh: crl !== null, revoked },
			...(grant ? { grant: { kind: grant.kind, ttl_sec: grant.ttlSec, crl_checked: grant.crlChecked, crl_fresh: grant.crlFresh } } : {}),
		};
	}

	async check(service: string, chain: PresentedChain, crl: CrlLiteCheck | null, grant?: GrantFacts): Promise<TrustAnchorDecision> {
		return decideTrustAnchor(await this.input(service, chain, crl, grant));
	}
}
