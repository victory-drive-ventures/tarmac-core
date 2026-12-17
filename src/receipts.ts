// SPDX-License-Identifier: Apache-2.0
/**
 * Receipt sealing and verification.
 *
 * Each receipt binds its payload, its predecessor's hash, and its signer's
 * kid into one SHA-256 (`receiptHash`), and the signer signs that hash with a
 * non-extractable ES256 key. Verification is independent of the producer:
 * recompute the hash from the receipt's own fields, check `kid` is the RFC
 * 7638 thumbprint of the embedded public key, verify the signature, and walk
 * prevHash links from genesis to head.
 */

import { canonicalStringify, jwkThumbprint, sha256Hex, signText, verifyText, type SigningIdentity } from "./crypto";
import type { LedgerHead, Receipt, ReceiptPayload } from "./interfaces";

export const GENESIS_HASH = "0".repeat(64);
export const EMPTY_HEAD: LedgerHead = { seq: -1, hash: GENESIS_HASH };

export async function computeReceiptHash(payload: ReceiptPayload, prevHash: string, kid: string): Promise<string> {
	return sha256Hex(canonicalStringify({ v: 1, payload, prevHash, kid }));
}

export async function sealReceipt(
	payload: ReceiptPayload,
	prevHash: string,
	identity: SigningIdentity,
): Promise<Receipt> {
	const receiptHash = await computeReceiptHash(payload, prevHash, identity.kid);
	return {
		v: 1,
		payload,
		prevHash,
		receiptHash,
		sig: await signText(identity, receiptHash),
		kid: identity.kid,
		publicKeyJwk: identity.publicKeyJwk,
	};
}

export interface ReceiptCheck {
	readonly hashIntact: boolean;
	readonly kidMatchesKey: boolean;
	readonly signatureValid: boolean;
	readonly valid: boolean;
}

export async function verifyReceipt(receipt: Receipt): Promise<ReceiptCheck> {
	const recomputed = await computeReceiptHash(receipt.payload, receipt.prevHash, receipt.kid);
	const hashIntact = recomputed === receipt.receiptHash;
	const kidMatchesKey = (await jwkThumbprint(receipt.publicKeyJwk)) === receipt.kid;
	const signatureValid = await verifyText(receipt.publicKeyJwk, receipt.receiptHash, receipt.sig);
	return { hashIntact, kidMatchesKey, signatureValid, valid: hashIntact && kidMatchesKey && signatureValid };
}

export interface ChainVerification {
	readonly ok: boolean;
	readonly checked: number;
	readonly brokenAt: number | null;
	readonly reason: string | null;
	readonly head: string | null;
	readonly signers: readonly string[];
}

/**
 * Walks receipts in order. A ledger that starts at seq 0 must start at the
 * genesis hash; a slice that starts later is anchored at its first prevHash.
 * Stops at the first failure.
 */
export async function verifyChain(receipts: readonly Receipt[]): Promise<ChainVerification> {
	const signers = new Set<string>();
	const fail = (i: number, reason: string): ChainVerification => ({
		ok: false,
		checked: i,
		brokenAt: i,
		reason,
		head: null,
		signers: [...signers],
	});
	let expectedPrev: string | null = null;
	let expectedSeq: number | null = null;
	for (let i = 0; i < receipts.length; i++) {
		const r = receipts[i]!;
		if (i === 0) {
			if (r.payload.seq === 0 && r.prevHash !== GENESIS_HASH) return fail(0, "seq 0 does not start at the genesis hash");
		} else if (r.prevHash !== expectedPrev) {
			return fail(i, `prevHash mismatch at index ${i}: chain is forked, reordered, or truncated`);
		}
		if (expectedSeq !== null && r.payload.seq !== expectedSeq) {
			return fail(i, `seq gap at index ${i}: expected ${expectedSeq}, found ${r.payload.seq}`);
		}
		const check = await verifyReceipt(r);
		if (!check.valid) {
			const what = !check.hashIntact ? "hash integrity" : !check.kidMatchesKey ? "kid/key binding" : "ECDSA signature";
			return fail(i, `receipt ${i} (seq ${r.payload.seq}) failed its ${what} check`);
		}
		signers.add(r.kid);
		expectedPrev = r.receiptHash;
		expectedSeq = r.payload.seq + 1;
	}
	return {
		ok: true,
		checked: receipts.length,
		brokenAt: null,
		reason: null,
		head: receipts.length > 0 ? receipts[receipts.length - 1]!.receiptHash : null,
		signers: [...signers],
	};
}

/** Throws unless `receipt` directly extends `head`. Shared by every sink. */
export function assertExtends(head: LedgerHead, receipt: Receipt): void {
	if (receipt.prevHash !== head.hash || receipt.payload.seq !== head.seq + 1) {
		throw new Error(
			`append refused: receipt seq ${receipt.payload.seq} does not extend head seq ${head.seq} (${head.hash.slice(0, 12)}…)`,
		);
	}
}
