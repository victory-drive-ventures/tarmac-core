// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
	createSigningIdentity,
	DSSE_INTOTO_PAYLOAD_TYPE,
	FlightRecorder,
	intotoStatement,
	pae,
	shannonEntropy,
	signStatement,
	toPep740,
	verifyStatement,
	type DsseTrustedKey,
	type PqSigner,
	type PqVerifier,
} from "../src/index";
import { openCoveLedger, openCrossTabLedger, verifyCoveEntries, type ChannelLike, type LockManagerLike } from "../src/internal/cove";
import { memoryAppendLog } from "../src/ledger/append-log";

const enc = new TextEncoder();

describe("DSSE / in-toto", () => {
	it("encodes PAE exactly as DSSE v1 specifies", () => {
		expect(new TextDecoder().decode(pae("http://example.com/HelloWorld", enc.encode("hello world")))).toBe("DSSEv1 29 http://example.com/HelloWorld 11 hello world");
	});

	const statement = intotoStatement([{ name: "receipt", digest: { sha256: "ab".repeat(32) } }], "https://airlock.dev/receipt/v1", { decision: "ALLOW" });

	it("round-trips a signed statement and emits a PEP 740 object", async () => {
		const id = await createSigningIdentity();
		const env = await signStatement(statement, id, { revocationEpoch: 2 });
		const trusted = new Map<string, DsseTrustedKey>([[id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256", minRevocationEpoch: 2 }]]);
		const v = await verifyStatement(env, trusted, { predicateType: "https://airlock.dev/receipt/v1" });
		expect(v.ok).toBe(true);
		expect(env.payloadType).toBe(DSSE_INTOTO_PAYLOAD_TYPE);
		const pep = toPep740(env, { certificate: null, transparency_entries: [] });
		expect(pep.envelope.signature).toBe(env.signatures[0]!.sig);
	});

	it("pins the alg per key: no agility, no downgrade", async () => {
		const id = await createSigningIdentity();
		const env = await signStatement(statement, id);
		const hybridPin = new Map<string, DsseTrustedKey>([[id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256+ML-DSA-65", minRevocationEpoch: 0, pqPublicKey: "pk" }]]);
		expect((await verifyStatement(env, hybridPin)).ok).toBe(false);
		const forged = { ...env, signatures: [{ ...env.signatures[0]!, alg: "ES256+ML-DSA-65" as const }] };
		const es256Pin = new Map<string, DsseTrustedKey>([[id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256", minRevocationEpoch: 0 }]]);
		expect((await verifyStatement(forged, es256Pin)).ok).toBe(false);
	});

	it("rejects stale revocation epochs, tampering and unknown keys", async () => {
		const id = await createSigningIdentity();
		const other = await createSigningIdentity();
		const env = await signStatement(statement, id, { revocationEpoch: 1 });
		const trusted = new Map<string, DsseTrustedKey>([[id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256", minRevocationEpoch: 2 }]]);
		expect(await verifyStatement(env, trusted)).toMatchObject({ ok: false, reason: expect.stringContaining("revocation epoch") });
		const ok = new Map(trusted).set(id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256", minRevocationEpoch: 0 });
		const tampered = { ...env, payload: btoa(JSON.stringify({ ...statement, predicate: { decision: "DENY" } })) };
		expect((await verifyStatement(tampered, ok)).ok).toBe(false);
		expect((await verifyStatement(env, new Map([[other.kid, { publicKeyJwk: other.publicKeyJwk, alg: "ES256", minRevocationEpoch: 0 }]]))).ok).toBe(false);
	});

	it("hybrid alg needs both halves and fails closed without a verifier", async () => {
		const id = await createSigningIdentity();
		const fakePq: PqSigner & PqVerifier = {
			sign: async (m) => new Uint8Array(await crypto.subtle.digest("SHA-256", m.slice())),
			verify: async (_pk, m, s) => Buffer.from(await crypto.subtle.digest("SHA-256", m.slice())).equals(Buffer.from(s)),
		};
		const env = await signStatement(statement, id, { alg: "ES256+ML-DSA-65", pq: fakePq });
		const trusted = new Map<string, DsseTrustedKey>([[id.kid, { publicKeyJwk: id.publicKeyJwk, alg: "ES256+ML-DSA-65", minRevocationEpoch: 0, pqPublicKey: "pk" }]]);
		expect((await verifyStatement(env, trusted, { pq: fakePq })).ok).toBe(true);
		expect((await verifyStatement(env, trusted)).ok).toBe(false);
		await expect(signStatement(statement, id, { alg: "ES256+ML-DSA-65" })).rejects.toThrow(/ML-DSA-65/);
	});
});

describe("FlightRecorder", () => {
	it("measures entropy", () => {
		expect(shannonEntropy(new Uint8Array(100))).toBe(0);
		expect(shannonEntropy(Uint8Array.from({ length: 256 }, (_, i) => i))).toBeCloseTo(8);
	});

	it("trips on slow-drip high-entropy egress that a rate limiter would pass", () => {
		let t = 0;
		const fr = new FlightRecorder({ highEntropyBudget: 3, now: () => (t += 61_000) });
		// Encrypted/compressed bytes: ~7.2 bits/byte over a 256-byte sample.
		const blob = () => crypto.getRandomValues(new Uint8Array(256));
		for (let i = 0; i < 3; i++) expect(fr.egress("s1", blob()).allowed).toBe(true);
		expect(fr.egress("s1", blob())).toMatchObject({ allowed: false, trip: "entropy_drip" });
		expect(fr.egress("s1", "plain text")).toMatchObject({ allowed: false, trip: "entropy_drip" });
		expect(fr.egress("s2", "plain text").allowed).toBe(true);
	});

	it("trips on window and session byte budgets, and on tainted egress when asked", () => {
		const t = 0;
		const fr = new FlightRecorder({ windowByteBudget: 100, sessionByteBudget: 1000, now: () => t });
		expect(fr.egress("a", "x".repeat(60)).allowed).toBe(true);
		expect(fr.egress("a", "x".repeat(60))).toMatchObject({ allowed: false, trip: "window_bytes" });
		const strict = new FlightRecorder({ blockTaintedEgress: true });
		strict.observeIngress("b", "trusted/internal");
		expect(strict.egress("b", "ok").allowed).toBe(true);
		strict.observeIngress("b", "untrusted/external");
		expect(strict.egress("b", "ok")).toMatchObject({ allowed: false, trip: "tainted_egress" });
		strict.reset("b");
		expect(strict.egress("b", "ok").allowed).toBe(true);
	});
});

// ------------------------------------------------------------------ cross-tab fakes

function fakeLocks(): LockManagerLike {
	const queues = new Map<string, Promise<unknown>>();
	return {
		request(name, _opts, cb) {
			const prev = queues.get(name) ?? Promise.resolve();
			const next = prev.then(() => cb());
			queues.set(name, next.catch(() => {}));
			return next;
		},
	};
}

function fakeHub() {
	const members = new Set<{ listeners: Set<(e: { data: unknown }) => void> }>();
	return (): ChannelLike => {
		const me = { listeners: new Set<(e: { data: unknown }) => void>() };
		members.add(me);
		return {
			postMessage(data) {
				const copy = structuredClone(data);
				for (const m of members) if (m !== me) for (const l of m.listeners) queueMicrotask(() => l({ data: copy }));
			},
			addEventListener: (_t, l) => me.listeners.add(l),
			removeEventListener: (_t, l) => me.listeners.delete(l),
			close: () => members.delete(me),
		};
	};
}

describe("cove cross-tab leader", () => {
	it("serializes appends from three tabs into one unforked chain, across a leader hand-off", async () => {
		const log = memoryAppendLog();
		const id = await createSigningIdentity();
		const locks = fakeLocks();
		const channel = fakeHub();
		const tabs = [0, 1, 2].map(() => openCrossTabLedger({ name: "cove", locks, channel: channel(), openLedger: () => openCoveLedger(log, id), timeoutMs: 2000 }));
		await tabs[0]!.elected;
		expect(tabs.map((t) => t.isLeader())).toEqual([true, false, false]);
		await Promise.all(tabs.flatMap((t, i) => [0, 1, 2].map((j) => t.append("op", { tab: i, j }, "trusted/internal"))));
		await tabs[0]!.close();
		await tabs[1]!.elected;
		await tabs[2]!.append("op", { after: "handoff" }, "untrusted/external");
		const entries = (await log.lines()).map((l) => JSON.parse(l));
		expect(entries).toHaveLength(10);
		expect((await verifyCoveEntries(entries)).ok).toBe(true);
		await tabs[1]!.close();
		await tabs[2]!.close();
	});
});
