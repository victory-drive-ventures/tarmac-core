// SPDX-License-Identifier: Apache-2.0
/**
 * Privacy-preserving policy-adherence proofs over a receipt chain.
 *
 * What this is: a DSSE / in-toto (PEP 740-compatible) statement, signed by the prover,
 * that commits to every receipt in a verified chain slice through a salted SHA-256
 * Merkle tree. Each leaf is the canonical JSON of {salt, seq, receiptHash, policySha256,
 * decision, reasonCode}, with a fresh 256-bit salt, so the root reveals nothing about a
 * leaf that is not opened. The statement also carries the chain head (the OPFS ledger
 * root the slice ends at), the policy digests in force, and decision counts.
 *
 * What this is NOT: a zero-knowledge proof. The counts and "every receipt was decided
 * under a listed policy" are asserted by the signer after it verified the chain, not
 * proven to a verifier who sees nothing. What a verifier CAN check without the receipts:
 * the signature, and any leaf the prover chooses to open (inclusion against the root).
 * An auditor given the receipts and salts can recompute the whole tree. The predicate
 * says so itself: `zero_knowledge: false`, `scheme: "salted-merkle-sha256"`.
 */

import { canonicalStringify, type SigningIdentity } from "../crypto";
import type { Receipt } from "../interfaces";
import { verifyChain } from "../receipts";
import { intotoStatement, signStatement, verifyStatement, type DsseEnvelope, type DsseTrustedKey } from "./dsse";
import { merkleLeafHash, merkleProof, merkleRootFromHashes, verifyMerkleProof, type MerkleInclusionProof } from "./merkle";

export const POLICY_ADHERENCE_PREDICATE = "https://tarmac.dev/attestation/policy-adherence/v1";

export interface PolicyAdherencePredicate {
	readonly format: "tarmac.policy-adherence-proof/v1";
	readonly scheme: "salted-merkle-sha256";
	readonly zero_knowledge: false;
	readonly merkle_root: string;
	readonly leaf_count: number;
	readonly chain: { readonly head: string; readonly anchor_prev_hash: string; readonly first_seq: number; readonly last_seq: number; readonly signers: readonly string[] };
	readonly policy_sha256s: readonly string[];
	readonly decisions: Readonly<Record<string, number>>;
	readonly period: { readonly from: string; readonly to: string };
	readonly issued_at: string;
}

export type PolicyAdherenceProofEnvelope = DsseEnvelope;

export interface AdherenceLeaf {
	readonly salt: string;
	readonly seq: number;
	readonly receiptHash: string;
	readonly policySha256: string;
	readonly decision: string;
	readonly reasonCode: string;
}

export interface AdherenceOpening {
	readonly leaf: AdherenceLeaf;
	readonly proof: MerkleInclusionProof;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/**
 * Builds and signs the proof. Refuses a broken chain, an empty slice, or a receipt whose
 * policy digest is not in `allowedPolicySha256s` (when given). Keeps the salts, so the
 * holder can open individual leaves later; the salts never go into the envelope.
 */
export class PrivacyPreservingComplianceProver {
	readonly #leaves: AdherenceLeaf[] = [];
	readonly #hashes: string[] = [];
	#envelope: PolicyAdherenceProofEnvelope | null = null;

	async prove(receipts: readonly Receipt[], signer: SigningIdentity, options: { allowedPolicySha256s?: readonly string[]; issuedAt?: string } = {}): Promise<{ envelope: PolicyAdherenceProofEnvelope; predicate: PolicyAdherencePredicate }> {
		if (this.#envelope) throw new Error("compliance-proof: a prover instance proves one slice");
		if (receipts.length === 0) throw new Error("compliance-proof: empty receipt slice");
		const chain = await verifyChain(receipts);
		if (!chain.ok || !chain.head) throw new Error(`compliance-proof: chain does not verify (${chain.reason ?? "unknown"})`);
		const allowed = options.allowedPolicySha256s ? new Set(options.allowedPolicySha256s) : null;
		const decisions: Record<string, number> = {};
		const policies = new Set<string>();
		for (const r of receipts) {
			const p = r.payload;
			if (allowed && !allowed.has(p.policySha256)) throw new Error(`compliance-proof: receipt ${p.seq} decided under an unlisted policy`);
			const leaf: AdherenceLeaf = { salt: hex(crypto.getRandomValues(new Uint8Array(32))), seq: p.seq, receiptHash: r.receiptHash, policySha256: p.policySha256, decision: p.decision, reasonCode: p.reasonCode };
			this.#leaves.push(leaf);
			this.#hashes.push(await merkleLeafHash(canonicalStringify(leaf)));
			decisions[p.decision] = (decisions[p.decision] ?? 0) + 1;
			policies.add(p.policySha256);
		}
		const root = await merkleRootFromHashes(this.#hashes);
		const first = receipts[0]!;
		const last = receipts[receipts.length - 1]!;
		const predicate: PolicyAdherencePredicate = {
			format: "tarmac.policy-adherence-proof/v1",
			scheme: "salted-merkle-sha256",
			zero_knowledge: false,
			merkle_root: root,
			leaf_count: receipts.length,
			chain: { head: chain.head, anchor_prev_hash: first.prevHash, first_seq: first.payload.seq, last_seq: last.payload.seq, signers: [...chain.signers].sort() },
			policy_sha256s: [...policies].sort(),
			decisions,
			period: { from: first.payload.ts, to: last.payload.ts },
			issued_at: options.issuedAt ?? new Date().toISOString(),
		};
		this.#envelope = await signStatement(intotoStatement([{ name: "policy-adherence", digest: { sha256: root } }], POLICY_ADHERENCE_PREDICATE, predicate), signer);
		return { envelope: this.#envelope, predicate };
	}

	/** Opens one leaf (its salt and fields) with an inclusion proof. Reveals only that receipt's summary. */
	async open(index: number): Promise<AdherenceOpening> {
		const leaf = this.#leaves[index];
		if (!leaf) throw new Error("compliance-proof: leaf index out of range");
		return { leaf, proof: await merkleProof(this.#hashes, index) };
	}
}

export type AdherenceVerification =
	| { readonly ok: true; readonly predicate: PolicyAdherencePredicate; readonly signer: string }
	| { readonly ok: false; readonly reason: string };

/** Verifies the signature and the predicate's shape; nothing here needs the receipts. */
export async function verifyPolicyAdherenceProof(envelope: unknown, trusted: ReadonlyMap<string, DsseTrustedKey>): Promise<AdherenceVerification> {
	try {
		const v = await verifyStatement<PolicyAdherencePredicate>(envelope as DsseEnvelope, trusted, { predicateType: POLICY_ADHERENCE_PREDICATE });
		if (!v.ok) return { ok: false, reason: v.reason };
		const p = v.statement.predicate;
		if (p?.format !== "tarmac.policy-adherence-proof/v1" || p.scheme !== "salted-merkle-sha256" || p.zero_knowledge !== false) return { ok: false, reason: "unexpected proof format" };
		if (!/^[0-9a-f]{64}$/.test(p.merkle_root) || !Number.isInteger(p.leaf_count) || p.leaf_count < 1) return { ok: false, reason: "malformed commitment" };
		if (!v.statement.subject.some((s) => s.digest.sha256 === p.merkle_root)) return { ok: false, reason: "subject does not bind the Merkle root" };
		const total = Object.values(p.decisions ?? {}).reduce((a, b) => a + (Number.isInteger(b) ? b : Number.NaN), 0);
		if (total !== p.leaf_count) return { ok: false, reason: "decision counts disagree with leaf_count" };
		return { ok: true, predicate: p, signer: v.keyid };
	} catch {
		return { ok: false, reason: "envelope is not a statement" };
	}
}

/** Checks an opened leaf against a verified predicate's root. Never throws. */
export async function verifyAdherenceOpening(predicate: PolicyAdherencePredicate, opening: AdherenceOpening): Promise<boolean> {
	try {
		if (opening.proof.size !== predicate.leaf_count) return false;
		if (!predicate.policy_sha256s.includes(opening.leaf.policySha256)) return false;
		return await verifyMerkleProof(await merkleLeafHash(canonicalStringify(opening.leaf)), opening.proof, predicate.merkle_root);
	} catch {
		return false;
	}
}
