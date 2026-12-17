// SPDX-License-Identifier: Apache-2.0
/**
 * DSSE (Dead Simple Signing Envelope) v1 over in-toto Statement v1.
 *
 *   PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
 *   envelope        = { payloadType, payload: base64(body), signatures[] }
 *
 * Zero cipher-suite agility: the algorithm is pinned per trusted key, never
 * read from the envelope. A signature names the alg it was made with, and the
 * verifier refuses it unless that equals the key's pin. Two algs exist:
 *
 *   "ES256"            ECDSA P-256 / SHA-256 (P1363), non-extractable key
 *   "ES256+ML-DSA-65"  hybrid upgrade hook: the ES256 signature AND an
 *                      ML-DSA-65 signature over the same PAE must both verify.
 *                      Tarmac ships no ML-DSA code; a host that pins this alg
 *                      must supply `pq.verify`, or verification fails closed.
 *
 * Each trusted key also carries a `minRevocationEpoch`: rotating a key bumps
 * the epoch, and signatures made under an older epoch stop verifying.
 */

import { base64Decode, base64Encode, jwkThumbprint, signBytes, verifyBytes, type SigningIdentity } from "../crypto";

export const DSSE_INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json";
export const INTOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1";

export type DsseAlg = "ES256" | "ES256+ML-DSA-65";
export const DSSE_ALGS: readonly DsseAlg[] = ["ES256", "ES256+ML-DSA-65"];

export interface ResourceDescriptor {
	readonly name?: string;
	readonly digest: Readonly<Record<string, string>>;
}

export interface InTotoStatement<P = unknown> {
	readonly _type: typeof INTOTO_STATEMENT_V1;
	readonly subject: readonly ResourceDescriptor[];
	readonly predicateType: string;
	readonly predicate: P;
}

export interface DsseSignature {
	readonly keyid: string;
	/** base64 ES256 (P1363) signature over PAE. */
	readonly sig: string;
	readonly alg: DsseAlg;
	readonly revocation_epoch: number;
	/** Present only for the hybrid alg: base64 ML-DSA-65 signature over PAE. */
	readonly pq_sig?: string;
}

export interface DsseEnvelope {
	readonly payloadType: string;
	readonly payload: string;
	readonly signatures: readonly DsseSignature[];
}

/** Host-supplied post-quantum half of the hybrid alg. */
export interface PqSigner {
	sign(pae: Uint8Array): Promise<Uint8Array>;
}
export interface PqVerifier {
	verify(publicKey: string, pae: Uint8Array, sig: Uint8Array): Promise<boolean>;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function pae(payloadType: string, body: Uint8Array): Uint8Array<ArrayBuffer> {
	const type = enc.encode(payloadType);
	const head = enc.encode(`DSSEv1 ${type.length} ${payloadType} ${body.length} `);
	const out = new Uint8Array(head.length + body.length);
	out.set(head, 0);
	out.set(body, head.length);
	return out;
}

export function intotoStatement<P>(subject: readonly ResourceDescriptor[], predicateType: string, predicate: P): InTotoStatement<P> {
	if (subject.length === 0) throw new Error("in-toto: a statement needs at least one subject");
	for (const s of subject) if (!s.digest || Object.keys(s.digest).length === 0) throw new Error("in-toto: every subject needs a digest");
	return { _type: INTOTO_STATEMENT_V1, subject, predicateType, predicate };
}

export interface DsseSignOptions {
	readonly alg?: DsseAlg;
	readonly revocationEpoch?: number;
	readonly pq?: PqSigner;
}

export async function signDsse(payloadType: string, body: Uint8Array, identity: SigningIdentity, options: DsseSignOptions = {}): Promise<DsseEnvelope> {
	const alg = options.alg ?? "ES256";
	if (!DSSE_ALGS.includes(alg)) throw new Error(`dsse: unsupported alg ${String(alg)}`);
	const epoch = options.revocationEpoch ?? 0;
	if (!Number.isInteger(epoch) || epoch < 0) throw new Error("dsse: revocation_epoch must be a non-negative integer");
	const bytes = pae(payloadType, body);
	const sig = base64Encode(await signBytes(identity, bytes));
	let pq_sig: string | undefined;
	if (alg === "ES256+ML-DSA-65") {
		if (!options.pq) throw new Error("dsse: ES256+ML-DSA-65 needs a host-supplied ML-DSA-65 signer");
		pq_sig = base64Encode(await options.pq.sign(bytes));
	}
	const signature: DsseSignature = pq_sig === undefined ? { keyid: identity.kid, sig, alg, revocation_epoch: epoch } : { keyid: identity.kid, sig, alg, revocation_epoch: epoch, pq_sig };
	return { payloadType, payload: base64Encode(body), signatures: [signature] };
}

export async function signStatement<P>(statement: InTotoStatement<P>, identity: SigningIdentity, options: DsseSignOptions = {}): Promise<DsseEnvelope> {
	return signDsse(DSSE_INTOTO_PAYLOAD_TYPE, enc.encode(JSON.stringify(statement)), identity, options);
}

export interface DsseTrustedKey {
	readonly publicKeyJwk: JsonWebKey;
	/** The one alg this key may sign with. */
	readonly alg: DsseAlg;
	readonly minRevocationEpoch: number;
	/** ML-DSA-65 public key (opaque to Tarmac) when alg is the hybrid. */
	readonly pqPublicKey?: string;
}

export type DsseVerification =
	| { readonly ok: true; readonly keyid: string; readonly payloadType: string; readonly body: Uint8Array }
	| { readonly ok: false; readonly reason: string };

/**
 * Accepts the envelope when at least one signature is from a trusted key,
 * uses exactly that key's pinned alg, meets its revocation epoch, and every
 * half of the alg verifies. Unknown keys are skipped, never trusted.
 */
export async function verifyDsse(
	envelope: DsseEnvelope,
	trusted: ReadonlyMap<string, DsseTrustedKey>,
	options: { readonly expectedPayloadType?: string; readonly pq?: PqVerifier } = {},
): Promise<DsseVerification> {
	if (!envelope || typeof envelope.payloadType !== "string" || typeof envelope.payload !== "string" || !Array.isArray(envelope.signatures)) return { ok: false, reason: "malformed envelope" };
	if (options.expectedPayloadType && envelope.payloadType !== options.expectedPayloadType) return { ok: false, reason: "unexpected payloadType" };
	let body: Uint8Array<ArrayBuffer>;
	try {
		body = base64Decode(envelope.payload);
	} catch {
		return { ok: false, reason: "payload is not base64" };
	}
	const bytes = pae(envelope.payloadType, body);
	let lastReason = "no signature from a trusted key";
	for (const s of envelope.signatures) {
		const key = trusted.get(s?.keyid);
		if (!key) continue;
		if ((await jwkThumbprint(key.publicKeyJwk)) !== s.keyid) {
			lastReason = "keyid does not match the pinned key";
			continue;
		}
		if (s.alg !== key.alg) {
			lastReason = `alg ${String(s.alg)} is not the alg pinned for this key (${key.alg})`;
			continue;
		}
		if (!Number.isInteger(s.revocation_epoch) || s.revocation_epoch < key.minRevocationEpoch) {
			lastReason = "signature predates the key's revocation epoch";
			continue;
		}
		let sigBytes: Uint8Array<ArrayBuffer>;
		try {
			sigBytes = base64Decode(s.sig);
		} catch {
			lastReason = "signature is not base64";
			continue;
		}
		if (!(await verifyBytes(key.publicKeyJwk, bytes, sigBytes))) {
			lastReason = "ES256 signature does not verify";
			continue;
		}
		if (key.alg === "ES256+ML-DSA-65") {
			if (!options.pq || !key.pqPublicKey || typeof s.pq_sig !== "string") {
				lastReason = "hybrid alg pinned but no ML-DSA-65 verifier, key or signature";
				continue;
			}
			let pqBytes: Uint8Array<ArrayBuffer>;
			try {
				pqBytes = base64Decode(s.pq_sig);
			} catch {
				lastReason = "pq signature is not base64";
				continue;
			}
			if (!(await options.pq.verify(key.pqPublicKey, bytes, pqBytes))) {
				lastReason = "ML-DSA-65 signature does not verify";
				continue;
			}
		}
		return { ok: true, keyid: s.keyid, payloadType: envelope.payloadType, body };
	}
	return { ok: false, reason: lastReason };
}

/** Verifies and parses an in-toto Statement v1 envelope. */
export async function verifyStatement<P = unknown>(
	envelope: DsseEnvelope,
	trusted: ReadonlyMap<string, DsseTrustedKey>,
	options: { readonly predicateType?: string; readonly pq?: PqVerifier } = {},
): Promise<{ readonly ok: true; readonly keyid: string; readonly statement: InTotoStatement<P> } | { readonly ok: false; readonly reason: string }> {
	const v = await verifyDsse(envelope, trusted, { expectedPayloadType: DSSE_INTOTO_PAYLOAD_TYPE, ...(options.pq ? { pq: options.pq } : {}) });
	if (!v.ok) return v;
	let statement: InTotoStatement<P>;
	try {
		statement = JSON.parse(dec.decode(v.body)) as InTotoStatement<P>;
	} catch {
		return { ok: false, reason: "payload is not JSON" };
	}
	if (statement?._type !== INTOTO_STATEMENT_V1) return { ok: false, reason: "not an in-toto Statement v1" };
	if (!Array.isArray(statement.subject) || statement.subject.length === 0 || statement.subject.some((s) => !s?.digest || Object.keys(s.digest).length === 0)) {
		return { ok: false, reason: "statement subjects need digests" };
	}
	if (options.predicateType && statement.predicateType !== options.predicateType) return { ok: false, reason: "unexpected predicateType" };
	return { ok: true, keyid: v.keyid, statement };
}

/**
 * PEP 740 attestation object: the in-toto Statement and its single DSSE
 * signature, both base64, plus the material that binds the signing key.
 */
export interface Pep740Attestation {
	readonly version: 1;
	readonly verification_material: { readonly certificate: string | null; readonly webauthn_credential_id?: string; readonly transparency_entries: readonly unknown[] };
	readonly envelope: { readonly statement: string; readonly signature: string };
}

export function toPep740(envelope: DsseEnvelope, material: Pep740Attestation["verification_material"]): Pep740Attestation {
	if (envelope.payloadType !== DSSE_INTOTO_PAYLOAD_TYPE) throw new Error("pep740: envelope must carry an in-toto statement");
	const s = envelope.signatures[0];
	if (!s || envelope.signatures.length !== 1) throw new Error("pep740: exactly one signature");
	return { version: 1, verification_material: material, envelope: { statement: envelope.payload, signature: s.sig } };
}
