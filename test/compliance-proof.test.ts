// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
	GENESIS_HASH,
	POLICY_ADHERENCE_PREDICATE,
	PrivacyPreservingComplianceProver,
	createSigningIdentity,
	intotoStatement,
	signStatement,
	sealReceipt,
	verifyAdherenceOpening,
	verifyPolicyAdherenceProof,
	type DsseTrustedKey,
	type Receipt,
	type ReceiptPayload,
	type SigningIdentity,
} from "../src/index";

const POLICY = "a".repeat(64);

function payload(seq: number, over: Partial<ReceiptPayload> = {}): ReceiptPayload {
	return {
		seq,
		ts: new Date(Date.UTC(2026, 11, 15, 6, 0, seq)).toISOString(),
		kind: "decision",
		action: "mcp:read",
		connector: "mcp:fs",
		tool: "read_file",
		decision: seq % 3 === 2 ? "DENY" : "ALLOW",
		reasonCode: seq % 3 === 2 ? "untrusted_lineage_blocks_mutation" : "read_only",
		blastRadius: "NONE",
		profile: "baseline",
		policySha256: POLICY,
		latencyUs: 10,
		taint: ["INTERNAL_VERIFIED"],
		detail: "Patient record 4411 read for case 77.",
		...over,
	};
}

async function chain(id: SigningIdentity, n: number, over: (i: number) => Partial<ReceiptPayload> = () => ({})): Promise<Receipt[]> {
	const out: Receipt[] = [];
	let prev = GENESIS_HASH;
	for (let i = 0; i < n; i++) {
		const r = await sealReceipt(payload(i, over(i)), prev, id);
		out.push(r);
		prev = r.receiptHash;
	}
	return out;
}

const pin = (id: SigningIdentity) => new Map<string, DsseTrustedKey>([[id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256", minRevocationEpoch: 0 }]]);

describe("PrivacyPreservingComplianceProver (salted Merkle, not ZK)", () => {
	it("commits to a verified chain, verifies offline, opens one leaf without revealing the others", async () => {
		const gate = await createSigningIdentity();
		const auditor = await createSigningIdentity();
		const receipts = await chain(gate, 7);
		const prover = new PrivacyPreservingComplianceProver();
		const { envelope, predicate } = await prover.prove(receipts, auditor, { allowedPolicySha256s: [POLICY] });
		expect(predicate).toMatchObject({ scheme: "salted-merkle-sha256", zero_knowledge: false, leaf_count: 7, decisions: { ALLOW: 5, DENY: 2 }, policy_sha256s: [POLICY] });
		expect(predicate.chain.head).toBe(receipts[6]!.receiptHash);
		expect(predicate.chain.signers).toEqual([gate.kid]);
		// Nothing in the envelope leaks receipt content, salts or receipt hashes.
		const raw = atob(envelope.payload);
		expect(raw).not.toContain("Patient record");
		expect(raw).not.toContain(receipts[3]!.receiptHash);

		const v = await verifyPolicyAdherenceProof(envelope, pin(auditor));
		expect(v.ok).toBe(true);
		if (!v.ok) return;
		const opening = await prover.open(2);
		expect(opening.leaf).toMatchObject({ seq: 2, decision: "DENY", receiptHash: receipts[2]!.receiptHash });
		expect(await verifyAdherenceOpening(v.predicate, opening)).toBe(true);
		// Tampering with any opened field, or replaying the proof at another position, fails.
		expect(await verifyAdherenceOpening(v.predicate, { ...opening, leaf: { ...opening.leaf, decision: "ALLOW" } })).toBe(false);
		expect(await verifyAdherenceOpening(v.predicate, { ...opening, proof: { ...opening.proof, index: 3 } })).toBe(false);
		// Same receipts, fresh salts: a different root (leaves are hiding).
		const again = await new PrivacyPreservingComplianceProver().prove(receipts, auditor);
		expect(again.predicate.merkle_root).not.toBe(predicate.merkle_root);
	});

	it("refuses broken chains, unlisted policies, empty slices, wrong signers and forged counts", async () => {
		const gate = await createSigningIdentity();
		const auditor = await createSigningIdentity();
		const receipts = await chain(gate, 4);
		const tampered = receipts.map((r, i) => (i === 1 ? { ...r, payload: { ...r.payload, decision: "DENY" as const } } : r));
		await expect(new PrivacyPreservingComplianceProver().prove(tampered, auditor)).rejects.toThrow(/chain does not verify/);
		const mixed = await chain(gate, 3, (i) => (i === 1 ? { policySha256: "b".repeat(64) } : {}));
		await expect(new PrivacyPreservingComplianceProver().prove(mixed, auditor, { allowedPolicySha256s: [POLICY] })).rejects.toThrow(/unlisted policy/);
		await expect(new PrivacyPreservingComplianceProver().prove([], auditor)).rejects.toThrow(/empty/);
		const prover = new PrivacyPreservingComplianceProver();
		const { envelope } = await prover.prove(receipts, auditor);
		await expect(prover.prove(receipts, auditor)).rejects.toThrow(/one slice/);
		expect((await verifyPolicyAdherenceProof(envelope, pin(gate))).ok).toBe(false);
		expect((await verifyPolicyAdherenceProof({ payload: 1 }, pin(auditor))).ok).toBe(false);
		await expect(prover.open(9)).rejects.toThrow(/out of range/);
		// A signer that overstates its counts, or claims zero knowledge, is refused by shape.
		const v = await verifyPolicyAdherenceProof(envelope, pin(auditor));
		if (!v.ok) throw new Error("expected ok");
		const forge = async (p: object) => verifyPolicyAdherenceProof(await signStatement(intotoStatement([{ name: "policy-adherence", digest: { sha256: v.predicate.merkle_root } }], POLICY_ADHERENCE_PREDICATE, p), auditor), pin(auditor));
		expect(await forge({ ...v.predicate, decisions: { ALLOW: 9 } })).toEqual({ ok: false, reason: "decision counts disagree with leaf_count" });
		expect(await forge({ ...v.predicate, zero_knowledge: true })).toEqual({ ok: false, reason: "unexpected proof format" });
		expect(await forge({ ...v.predicate, merkle_root: "f".repeat(64) })).toEqual({ ok: false, reason: "subject does not bind the Merkle root" });
	});
});
