// SPDX-License-Identifier: Apache-2.0
/**
 * Reef: pre-ingress taint provenance with cryptographic lineage.
 *
 * Every payload is stamped *before* it enters the enclave with one of two
 * origins: `untrusted/external` (anything from outside the trust boundary:
 * web pages, search results, third-party tool output) or `trusted/internal`.
 * A stamp binds the payload's SHA-256, its origin, its source label and its
 * parent stamp's lineage hash, and is signed with a non-extractable ES256
 * key. Derived data names its parents, so lineage forms a hash-linked DAG.
 *
 * Evaluation is fail-closed: a stamp that does not verify, is signed by an
 * unpinned key, or names a parent missing from the set is treated as
 * untrusted/external. Taint only propagates forward: any untrusted ancestor
 * makes the whole evaluation untrusted.
 */

import { canonicalStringify, jwkThumbprint, publicOnlyJwk, sha256Hex, signText, verifyText, type SigningIdentity } from "../crypto";
import type { TaintTag } from "../interfaces";

export type ReefOrigin = "untrusted/external" | "trusted/internal";
export const REEF_ORIGINS: readonly ReefOrigin[] = ["untrusted/external", "trusted/internal"];

export interface ReefStampBody {
	readonly v: 1;
	readonly origin: ReefOrigin;
	/** Free-form source label, e.g. "web:example.com" or "tool:fs.read". Display only. */
	readonly source: string;
	readonly contentSha256: string;
	/** Lineage hashes of the stamps this payload was derived from (sorted). */
	readonly parents: readonly string[];
	readonly ts: string;
	readonly kid: string;
}

export interface ReefStamp extends ReefStampBody {
	/** SHA-256(canonical(body)). */
	readonly lineageHash: string;
	/** ES256 over lineageHash, base64url. */
	readonly sig: string;
	readonly publicKeyJwk: JsonWebKey;
}

export interface StampOptions {
	readonly origin: ReefOrigin;
	readonly source: string;
	readonly parents?: readonly ReefStamp[];
	readonly ts?: string;
}

export async function stampReef(content: string | Uint8Array, options: StampOptions, identity: SigningIdentity): Promise<ReefStamp> {
	if (!REEF_ORIGINS.includes(options.origin)) throw new Error(`reef: unknown origin ${String(options.origin)}`);
	const body: ReefStampBody = {
		v: 1,
		origin: options.origin,
		source: options.source,
		contentSha256: await sha256Hex(typeof content === "string" ? content : new Uint8Array(content)),
		parents: [...new Set((options.parents ?? []).map((p) => p.lineageHash))].sort(),
		ts: options.ts ?? new Date().toISOString(),
		kid: identity.kid,
	};
	const lineageHash = await sha256Hex(canonicalStringify(body));
	return { ...body, lineageHash, sig: await signText(identity, lineageHash), publicKeyJwk: identity.publicKeyJwk };
}

function bodyOf(s: ReefStamp): ReefStampBody {
	return { v: s.v, origin: s.origin, source: s.source, contentSha256: s.contentSha256, parents: s.parents, ts: s.ts, kid: s.kid };
}

/** Hash, kid binding and signature of one stamp. Never throws. */
export async function verifyReefStamp(stamp: ReefStamp, content?: string | Uint8Array): Promise<boolean> {
	try {
		if (stamp.v !== 1 || !REEF_ORIGINS.includes(stamp.origin) || !Array.isArray(stamp.parents)) return false;
		if ((await sha256Hex(canonicalStringify(bodyOf(stamp)))) !== stamp.lineageHash) return false;
		if ((await jwkThumbprint(stamp.publicKeyJwk)) !== stamp.kid) return false;
		if (!(await verifyText(publicOnlyJwk(stamp.publicKeyJwk), stamp.lineageHash, stamp.sig))) return false;
		if (content !== undefined) {
			const digest = await sha256Hex(typeof content === "string" ? content : new Uint8Array(content));
			if (digest !== stamp.contentSha256) return false;
		}
		return true;
	} catch {
		return false;
	}
}

export interface ReefEvaluation {
	readonly origin: ReefOrigin;
	/** Taint tags for the existing gate input (`taint_lineage`). */
	readonly taint: readonly TaintTag[];
	/** True only when every stamp verified, was signed by a pinned key, and every parent was present. */
	readonly verified: boolean;
	/** Lineage hashes evaluated, in input order. */
	readonly lineage: readonly string[];
	readonly problems: readonly string[];
}

export function reefOriginToTaint(origin: ReefOrigin): TaintTag {
	return origin === "trusted/internal" ? "INTERNAL_VERIFIED" : "UNTRUSTED_EXTERNAL";
}

export interface ReefEvaluateOptions {
	/** Pinned stamping kids. A stamp from any other key counts as untrusted. */
	readonly trustedKids: ReadonlySet<string>;
}

/**
 * Evaluates the stamps carried by one payload (the stamp of the payload
 * itself plus its ancestors). Empty input is untrusted: absence of a stamp
 * is never evidence of trust.
 */
export async function evaluateReef(stamps: readonly ReefStamp[], options: ReefEvaluateOptions): Promise<ReefEvaluation> {
	const problems: string[] = [];
	if (stamps.length === 0) problems.push("no reef stamp: payload was never stamped at ingress");
	const known = new Set(stamps.map((s) => s.lineageHash));
	let untrusted = stamps.length === 0;
	for (const s of stamps) {
		const label = typeof s?.lineageHash === "string" ? s.lineageHash.slice(0, 12) : "?";
		if (!(await verifyReefStamp(s))) {
			problems.push(`stamp ${label} failed verification`);
			untrusted = true;
			continue;
		}
		if (!options.trustedKids.has(s.kid)) {
			problems.push(`stamp ${label} signed by unpinned key ${s.kid.slice(0, 12)}`);
			untrusted = true;
		}
		for (const p of s.parents) {
			if (!known.has(p)) {
				problems.push(`stamp ${label} names missing parent ${p.slice(0, 12)}`);
				untrusted = true;
			}
		}
		if (s.origin === "untrusted/external") untrusted = true;
	}
	const origin: ReefOrigin = untrusted ? "untrusted/external" : "trusted/internal";
	return {
		origin,
		taint: [reefOriginToTaint(origin)],
		verified: problems.length === 0,
		lineage: stamps.map((s) => s?.lineageHash).filter((h): h is string => typeof h === "string"),
		problems,
	};
}

/** The generic middleware seam a host plugs Reef into. */
export interface ReefMiddleware {
	stamp(content: string | Uint8Array, options: StampOptions): Promise<ReefStamp>;
	evaluate(stamps: readonly ReefStamp[]): Promise<ReefEvaluation>;
}

export function createReefMiddleware(identity: SigningIdentity, trustedKids: ReadonlySet<string> = new Set([identity.kid])): ReefMiddleware {
	return {
		stamp: (content, options) => stampReef(content, options, identity),
		evaluate: (stamps) => evaluateReef(stamps, { trustedKids }),
	};
}
