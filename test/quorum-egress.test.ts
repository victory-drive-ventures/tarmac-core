// SPDX-License-Identifier: Apache-2.0
import { beforeAll, describe, expect, it } from "vitest";
import { createSigningIdentity, createWasmPolicy, intotoStatement, sha256Hex, signStatement, type SigningIdentity } from "../src/index";
import { compileRegoToWasm } from "../src/build/compile";
import {
	custodyKeyOf,
	decideQuorum,
	genesisCustodySet,
	rotateCustody,
	signQuorum,
	verifyCustodyChain,
	verifyQuorum,
	type CustodyRole,
	type QuorumAction,
} from "../src/internal/cove";
import { CONSORTIUM_DIRECTORY_PREDICATE, decideEgress, lookupRecipient, verifyConsortiumDirectory, type ConsortiumDirectory } from "../src/internal/beacon";

const ab = (b: Uint8Array) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
const unwrap = (raw: unknown) => (Array.isArray(raw) ? (raw[0] as { result: Record<string, unknown> }).result : (raw as Record<string, unknown>));

let hw: SigningIdentity, tpm: SigningIdentity, rec: SigningIdentity, hw2: SigningIdentity;
beforeAll(async () => {
	[hw, tpm, rec, hw2] = await Promise.all([createSigningIdentity(), createSigningIdentity(), createSigningIdentity(), createSigningIdentity()]);
});

const set0 = () => genesisCustodySet({ hardware: custodyKeyOf(hw), tpm: custodyKeyOf(tpm), recovery: custodyKeyOf(rec) });
const receipt = async (n: number) => intotoStatement([{ name: `receipt:${n}`, digest: { sha256: await sha256Hex(`r${n}`) } }], "https://airlock.dev/attestation/execution-receipt/v1", { n });

describe("2-of-3 quorum custody", () => {
	it("routine signing needs the security key and the TPM key", async () => {
		const s = set0();
		const ok = await verifyQuorum(await signQuorum(await receipt(1), [hw, tpm]), s, "routine");
		expect(ok).toMatchObject({ ok: true, roles: ["hardware", "tpm"] });
		const noHw = await verifyQuorum(await signQuorum(await receipt(2), [tpm, rec]), s, "routine");
		expect(noHw).toMatchObject({ ok: false, code: "quorum_routine_needs_hardware_and_tpm" });
		const one = await verifyQuorum(await signQuorum(await receipt(3), [hw]), s, "break_glass");
		expect(one).toMatchObject({ ok: false, code: "quorum_below_threshold" });
		// The same key twice is still one role.
		expect(await verifyQuorum(await signQuorum(await receipt(4), [hw, hw]), s, "routine")).toMatchObject({ ok: false });
	});

	it("rotates a lost security key with TPM + recovery and keeps old receipts verifiable", async () => {
		const s0 = set0();
		const before = await signQuorum(await receipt(10), [hw, tpm]);
		await expect(rotateCustody(s0, "hardware", custodyKeyOf(hw2), [hw, tpm])).rejects.toThrow(/quorum_replaced_role_cannot_approve/);
		const { set: s1, envelope: rot } = await rotateCustody(s0, "hardware", custodyKeyOf(hw2), [tpm, rec]);
		expect(s1.epoch).toBe(1);
		const chain = await verifyCustodyChain(s0, [rot]);
		expect(chain.ok).toBe(true);
		if (!chain.ok) return;
		// Receipt from epoch 0 still verifies against set 0; the lost key no longer counts at epoch 1.
		expect((await verifyQuorum(before, chain.sets[0]!, "routine")).ok).toBe(true);
		expect((await verifyQuorum(await signQuorum(await receipt(11), [hw, tpm]), chain.sets[1]!, "routine")).ok).toBe(false);
		expect((await verifyQuorum(await signQuorum(await receipt(12), [hw2, tpm]), chain.sets[1]!, "routine")).ok).toBe(true);
	});

	it("refuses a chain whose rotation was tampered with", async () => {
		const s0 = set0();
		const { envelope } = await rotateCustody(s0, "hardware", custodyKeyOf(hw2), [tpm, rec]);
		const body = JSON.parse(atob(envelope.payload));
		body.predicate.new_set.keys.tpm = custodyKeyOf(hw2);
		const forged = { ...envelope, payload: btoa(JSON.stringify(body)) };
		expect((await verifyCustodyChain(s0, [forged])).ok).toBe(false);
		const self = await signQuorum(intotoStatement([{ name: "x", digest: { sha256: "0".repeat(64) } }], "https://airlock.dev/attestation/custody-rotation/v1", { from_epoch: 0, to_epoch: 1, replaced_role: "recovery", new_set: { ...s0, epoch: 1 } }), [tpm, hw]);
		expect(await verifyCustodyChain(s0, [self])).toMatchObject({ ok: false });
		expect(() => genesisCustodySet({ hardware: custodyKeyOf(hw), tpm: custodyKeyOf(hw), recovery: custodyKeyOf(rec) })).toThrow(/three different keys/);
	});

	it("decideQuorum matches the compiled quorum.rego", async () => {
		const c = await compileRegoToWasm({ name: "quorum", entrypoint: "tarmac/primitives/quorum/decision", roots: ["policies/primitives"] });
		const p = await createWasmPolicy(ab(c.wasm), c.entrypoint);
		const R: CustodyRole[] = ["hardware", "tpm", "recovery"];
		const subsets = [[], ...R.map((r) => [r]), ...R.flatMap((a, i) => R.slice(i + 1).map((b) => [a, b])), R, ["tpm", "tpm"]];
		for (const action of ["routine", "rotation", "break_glass", "other"] as QuorumAction[])
			for (const verified_roles of subsets)
				for (const replaced_role of [undefined, ...R]) {
					const f = { action, verified_roles: verified_roles as CustodyRole[], ...(replaced_role ? { replaced_role } : {}) };
					const w = unwrap(p.evaluate(f));
					expect({ a: decideQuorum(f).allow, r: decideQuorum(f).reason_code }, JSON.stringify(f)).toEqual({ a: w.allow, r: w.reason_code });
				}
	});
});

describe("consortium directory and irreversibility", () => {
	const dir = (version: number, issued_at = new Date().toISOString()): ConsortiumDirectory => ({
		version,
		issued_at,
		entries: [
			{ kind: "domain", value: "payments.example", status: "verified", include_subdomains: true },
			{ kind: "domain", value: "evil.payments.example", status: "revoked" },
			{ kind: "webhook", value: "https://hooks.example/ingest?team=7", status: "verified" },
			{ kind: "mailbox", value: "AP@Vendor.example", status: "verified" },
		],
	});

	it("verifies a signed directory and refuses rollback, staleness and the wrong key", async () => {
		const reg = await createSigningIdentity();
		const trusted = new Map([[reg.kid, { publicKeyJwk: reg.publicKeyJwk, alg: "ES256" as const, minRevocationEpoch: 0 }]]);
		const env = await signStatement(intotoStatement([{ name: "directory:3", digest: { sha256: "a".repeat(64) } }], CONSORTIUM_DIRECTORY_PREDICATE, dir(3)), reg);
		const now = Date.now();
		const ok = await verifyConsortiumDirectory(env, trusted, { nowMs: now, maxAgeMs: 3_600_000, minVersion: 3 });
		expect(ok.ok).toBe(true);
		expect(await verifyConsortiumDirectory(env, trusted, { nowMs: now, maxAgeMs: 3_600_000, minVersion: 4 })).toMatchObject({ ok: false, code: "directory_rollback" });
		expect(await verifyConsortiumDirectory(env, trusted, { nowMs: now + 7_200_000, maxAgeMs: 3_600_000 })).toMatchObject({ ok: false, code: "directory_stale" });
		expect(await verifyConsortiumDirectory(env, new Map(), { nowMs: now, maxAgeMs: 3_600_000 })).toMatchObject({ ok: false, code: "directory_untrusted" });
	});

	it("looks recipients up exactly, revoked over verified", () => {
		const d = dir(1);
		expect(lookupRecipient(d, "domain", "api.payments.example")).toBe("verified");
		expect(lookupRecipient(d, "domain", "evil.payments.example")).toBe("revoked");
		expect(lookupRecipient(d, "domain", "payments.example.attacker.example")).toBe("unknown");
		expect(lookupRecipient(d, "webhook", "https://HOOKS.example/ingest?team=7#x")).toBe("verified");
		expect(lookupRecipient(d, "webhook", "http://hooks.example/ingest?team=7")).toBe("unknown");
		expect(lookupRecipient(d, "webhook", "https://hooks.example/ingest?team=8")).toBe("unknown");
		expect(lookupRecipient(d, "mailbox", "ap@vendor.example")).toBe("verified");
		expect(lookupRecipient(d, "mailbox", "not an address")).toBe("unknown");
	});

	it("decideEgress matches the compiled egress_irreversibility.rego", async () => {
		const c = await compileRegoToWasm({ name: "egress", entrypoint: "tarmac/primitives/egress_irreversibility/decision", roots: ["policies/primitives"] });
		const p = await createWasmPolicy(ab(c.wasm), c.entrypoint);
		let seed = 3;
		const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
		const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
		const cases: unknown[] = [{}, { action: null }, { action: { reversibility: "irreversible_external_commit" }, egress: [] }];
		for (let i = 0; i < 500; i++)
			cases.push({
				action: { reversibility: pick(["reversible_draft", "irreversible_external_commit", "", 1, undefined]), category: pick(["wire_transfer", "external_email", "production_deploy", "bulk_delete", "fax", undefined]) },
				egress: { leaves_loopback: pick([true, false, "no", undefined]) },
				directory: { status: pick(["verified", "revoked", "unknown", undefined]) },
				brief: { side_by_side: pick([true, false, "true"]), diff_ack: pick([true, false, undefined]), dwell_ms: pick([0, 9_999, 10_000, 15_000, 20_000, 30_000, "30000", undefined]) },
			});
		const seen = new Set<string>();
		for (const f of cases) {
			const t = decideEgress(f as never);
			const w = unwrap(p.evaluate(f));
			expect({ a: t.allow, s: t.status, r: t.reason_code, f: t.friction }, JSON.stringify(f)).toEqual({ a: w.allow, s: w.status, r: w.reason_code, f: w.friction });
			seen.add(t.reason_code);
		}
		expect(seen.size).toBe(8);
	});
});
