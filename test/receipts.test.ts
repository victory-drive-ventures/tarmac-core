// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
	GENESIS_HASH,
	MemoryReceiptSink,
	createSigningIdentity,
	generateSigningKeyPair,
	identityFromKeyPair,
	jwkThumbprint,
	sealReceipt,
	verifyChain,
	verifyReceipt,
	type Receipt,
	type ReceiptPayload,
	type SigningIdentity,
} from "../src/index";

function payload(seq: number, over: Partial<ReceiptPayload> = {}): ReceiptPayload {
	return {
		seq,
		ts: new Date(Date.UTC(2026, 11, 14, 10, 0, seq)).toISOString(),
		kind: "decision",
		action: "mcp:read",
		connector: "mcp:fs",
		tool: "read_file",
		decision: "ALLOW",
		reasonCode: "read_only",
		blastRadius: "NONE",
		profile: "baseline",
		policySha256: "a".repeat(64),
		latencyUs: 12.5,
		taint: ["INTERNAL_VERIFIED"],
		detail: "Read-only call.",
		...over,
	};
}

async function chain(identity: SigningIdentity, n: number): Promise<Receipt[]> {
	const sink = new MemoryReceiptSink();
	for (let i = 0; i < n; i++) sink.append(await sealReceipt(payload(i), sink.head().hash, identity));
	return [...sink.readAll()];
}

describe("signing keys", () => {
	it("generates non-extractable private keys whose kid is the RFC 7638 thumbprint", async () => {
		const pair = await generateSigningKeyPair();
		expect(pair.privateKey.extractable).toBe(false);
		const id = await identityFromKeyPair(pair);
		expect(id.kid).toBe(await jwkThumbprint(id.publicKeyJwk));
		expect(id.publicKeyJwk).not.toHaveProperty("d");
		await expect(crypto.subtle.exportKey("jwk", pair.privateKey)).rejects.toThrow();
	});

	it("refuses an extractable key", async () => {
		const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]); // nosemgrep: tarmac-extractable-key -- negative test
		await expect(identityFromKeyPair(pair)).rejects.toThrow(/non-extractable/);
	});
});

describe("hash-chained receipts", () => {
	it("verifies a clean chain from genesis", async () => {
		const id = await createSigningIdentity();
		const receipts = await chain(id, 5);
		expect(receipts[0]!.prevHash).toBe(GENESIS_HASH);
		const v = await verifyChain(receipts);
		expect(v).toMatchObject({ ok: true, checked: 5, brokenAt: null, signers: [id.kid] });
		expect(v.head).toBe(receipts[4]!.receiptHash);
	});

	it("detects a tampered payload", async () => {
		const receipts = await chain(await createSigningIdentity(), 4);
		receipts[2] = { ...receipts[2]!, payload: { ...receipts[2]!.payload, decision: "DENY" } };
		const v = await verifyChain(receipts);
		expect(v.ok).toBe(false);
		expect(v.brokenAt).toBe(2);
		expect(v.reason).toMatch(/hash integrity/);
	});

	it("detects a re-hashed receipt whose signature no longer matches", async () => {
		const id = await createSigningIdentity();
		const receipts = await chain(id, 3);
		const other = await sealReceipt(payload(1, { decision: "DENY" }), receipts[0]!.receiptHash, id);
		// Splice a validly signed but different receipt into the middle: its hash differs from what receipt 2 chains to.
		receipts[1] = other;
		const v = await verifyChain(receipts);
		expect(v).toMatchObject({ ok: false, brokenAt: 2 });
		expect(v.reason).toMatch(/prevHash mismatch/);
	});

	it("detects a forged signature and a swapped key", async () => {
		const [a, b] = [await createSigningIdentity(), await createSigningIdentity()];
		const [r] = await chain(a, 1);
		const forgedSig = { ...r!, sig: (await sealReceipt(r!.payload, r!.prevHash, b)).sig };
		expect((await verifyReceipt(forgedSig)).signatureValid).toBe(false);
		const swappedKey = { ...r!, publicKeyJwk: b.publicKeyJwk };
		expect((await verifyReceipt(swappedKey)).kidMatchesKey).toBe(false);
	});

	it("detects deletion, reordering, and a seq-0 slice that skips genesis", async () => {
		const receipts = await chain(await createSigningIdentity(), 4);
		expect((await verifyChain([receipts[0]!, receipts[2]!, receipts[3]!])).brokenAt).toBe(1);
		expect((await verifyChain([receipts[1]!, receipts[0]!])).ok).toBe(false);
		const fakeGenesis = { ...receipts[0]!, prevHash: "f".repeat(64) };
		expect((await verifyChain([fakeGenesis])).reason).toMatch(/genesis/);
		// A later slice is anchored at its own first prevHash.
		expect((await verifyChain(receipts.slice(2))).ok).toBe(true);
	});

	it("sinks refuse appends that do not extend head", async () => {
		const id = await createSigningIdentity();
		const sink = new MemoryReceiptSink();
		const r0 = await sealReceipt(payload(0), GENESIS_HASH, id);
		sink.append(r0);
		expect(() => sink.append(r0)).toThrow(/append refused/);
		const fork = await sealReceipt(payload(1), GENESIS_HASH, id);
		expect(() => sink.append(fork)).toThrow(/append refused/);
		expect(sink.head()).toEqual({ seq: 0, hash: r0.receiptHash });
	});
});
