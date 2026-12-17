// SPDX-License-Identifier: Apache-2.0
import { beforeAll, describe, expect, it } from "vitest";
import { compileRegoToWasm, coreGateTargets } from "../src/build/compile";
import {
	createSigningIdentity,
	createWasmPolicy,
	GENESIS_HASH,
	InProcessEnclaveHost,
	memoryAppendLog,
	openTaintedMemory,
	type ConnectorCall,
	type OpfsDirectoryLike,
	type OpfsFileHandleLike,
	type PolicySwapRequest,
	type Receipt,
} from "../src/index";
import { covePartitionBackend, memoryKeyStore, openCoveLedger, openKeyCustody, partitionFileName, verifyCoveEntries } from "../src/internal/cove";
import { defaultReceiptInput, replayAudit, runPolicyCases } from "../src/internal/hangar";
import { parseFlightplanBundle, signFlightplanBundle, stageHotSwap, verifyFlightplanBundle } from "../src/internal/flightplan";
import { createBeacon, pickManifest, staticEdgeSource } from "../src/internal/beacon";
import { exportTideBundle, planCompaction, segmentsLink, verifyTideBundle } from "../src/internal/tide";

/** In-memory OPFS directory supporting several files (async writable path only). */
function fakeDir(): OpfsDirectoryLike & { files: Map<string, Uint8Array> } {
	const files = new Map<string, Uint8Array>();
	return {
		files,
		getFileHandle: async (name) => {
			if (!files.has(name)) files.set(name, new Uint8Array());
			const handle: OpfsFileHandleLike = {
				getFile: async () => {
					const d = files.get(name)!;
					return { size: d.byteLength, arrayBuffer: async () => d.slice().buffer };
				},
				createWritable: async ({ keepExistingData } = {}) => {
					let buf = keepExistingData ? files.get(name)!.slice() : new Uint8Array();
					let pos = 0;
					return {
						seek: async (p: number) => void (pos = p),
						write: async (d: string | Uint8Array) => {
							const bytes = typeof d === "string" ? new TextEncoder().encode(d) : d;
							const next = new Uint8Array(Math.max(buf.byteLength, pos + bytes.byteLength));
							next.set(buf);
							next.set(bytes, pos);
							buf = next;
							pos += bytes.byteLength;
						},
						truncate: async (n: number) => void (buf = buf.slice(0, n)),
						close: async () => void files.set(name, buf),
					};
				},
			};
			return handle;
		},
	};
}

let baseline: PolicySwapRequest;
let strictWasm: Uint8Array;

beforeAll(async () => {
	const [b, s] = await Promise.all(coreGateTargets().map((t) => compileRegoToWasm(t)));
	baseline = { bytes: b!.wasm.slice().buffer, expectedSha256: b!.sha256, origin: "build", label: "gate-baseline" };
	strictWasm = s!.wasm;
});

const call = (tool: string, action: ConnectorCall["action"], trust: "first_party" | "third_party" = "first_party"): ConnectorCall => ({
	connector: { kind: "mcp", id: "fs", trust },
	tool,
	action,
	manifestValid: true,
});

async function hostWithReceipts(): Promise<{ host: InProcessEnclaveHost; receipts: Receipt[] }> {
	const host = (await InProcessEnclaveHost.start(baseline)).host;
	await host.evaluate(call("read_file", "mcp:read"));
	await host.evaluate(call("post", "mcp:egress"));
	await host.evaluate(call("write_file", "mcp:write"));
	const bundle = await host.exportReceipts("standard-chromium");
	return { host, receipts: [...bundle.receipts] };
}

describe("cove", () => {
	it("keeps taint partitions in separate OPFS files and survives reopen", async () => {
		const dir = fakeDir();
		const backend = covePartitionBackend({ dir });
		const trusted = openTaintedMemory(backend, { session: "sess-1", taint: "trusted/internal" });
		const untrusted = openTaintedMemory(backend, { session: "sess-1", taint: "untrusted/external" });
		await untrusted.write("k", "poison");
		await trusted.write("k", "clean");
		await trusted.write("k", "clean-2");
		expect(await trusted.read("k")).toBe("clean-2");
		expect(dir.files.size).toBe(2);
		const name = await partitionFileName({ session: "sess-1", taint: "trusted/internal" });
		expect(name).toMatch(/^cove\.trusted\.[0-9a-f]{32}\.ndjson$/);
		await backend.close();

		const reopened = openTaintedMemory(covePartitionBackend({ dir }), { session: "sess-1", taint: "trusted/internal" });
		expect(await reopened.read("k")).toBe("clean-2");
		expect(await openTaintedMemory(covePartitionBackend({ dir }), { session: "sess-2", taint: "trusted/internal" }).read("k")).toBeUndefined();
	});

	it("custody keeps a non-extractable key across reopen and rotates", async () => {
		const store = memoryKeyStore();
		const first = await openKeyCustody(store);
		expect(first.restored).toBe(false);
		expect(first.identity.privateKey.extractable).toBe(false);
		const again = await openKeyCustody(store);
		expect(again.restored).toBe(true);
		expect(again.identity.kid).toBe(first.identity.kid);
		const rotated = await again.rotate();
		expect(rotated.kid).not.toBe(first.identity.kid);
		const leaky = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
		const extractableStore = { load: async () => ({ ...leaky, privateKey: { ...leaky.privateKey, extractable: true } as CryptoKey }), save: async () => undefined };
		await expect(openKeyCustody(extractableStore)).rejects.toThrow(/extractable/);
	});

	it("ledger chains, signs, records taint, and refuses a tampered file", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const ledger = await openCoveLedger(log, id, () => "2026-12-14T00:00:00.000Z");
		await ledger.append("memory.write", { key: "k" }, "trusted/internal");
		const e2 = await ledger.append("memory.write", { key: "k2" }, "untrusted/external");
		expect(e2.seq).toBe(1);
		expect(e2.taint).toBe("untrusted/external");
		expect(ledger.entries()[0]!.prevHash).toBe(GENESIS_HASH);
		expect(await verifyCoveEntries(ledger.entries())).toMatchObject({ ok: true, count: 2 });

		const lines = await log.lines();
		const tampered = lines.map((l, i) => (i === 0 ? l.replace('"trusted/internal"', '"untrusted/external"') : l));
		await expect(openCoveLedger(memoryAppendLog(tampered), id)).rejects.toThrow(/entry 0/);
		await expect(openCoveLedger(memoryAppendLog([lines[1]!]), id)).rejects.toThrow(/seq 1 at index 0/);
		await expect(ledger.append("x", {}, "nope" as never)).rejects.toThrow(/unknown taint/);
	});
});

describe("hangar", () => {
	it("runs table-driven cases against the compiled gate", async () => {
		const policy = await createWasmPolicy(baseline.bytes, "tarmac/gate/decision");
		const base = { connector: { kind: "mcp", id: "fs", trust: "first_party" }, tool: "t", taint_lineage: ["INTERNAL_VERIFIED"], manifest_valid: true };
		const report = runPolicyCases(policy, [
			{ name: "read allowed", input: { ...base, action: "mcp:read" }, expect: { status: "ALLOW" } },
			{ name: "empty denied", input: {}, expect: { status: "DENY" } },
			{ name: "deliberately wrong", input: { ...base, action: "mcp:read" }, expect: { status: "DENY" } },
		]);
		expect(report.passed).toBe(2);
		expect(report.failed).toBe(1);
		expect(report.results[2]!.mismatches[0]).toMatch(/status/);
	});

	it("replays an audit deterministically and flags divergence under another policy", async () => {
		const { receipts } = await hostWithReceipts();
		const toInput = defaultReceiptInput(() => ({ kind: "mcp", trust: "first_party" }));
		const same = await replayAudit(receipts, await createWasmPolicy(baseline.bytes, "tarmac/gate/decision"), toInput);
		expect(same).toMatchObject({ deterministic: true, crossPolicy: 0 });
		expect(same.replayed).toBe(3);
		const strict = await createWasmPolicy(strictWasm.slice().buffer, "tarmac/gate/decision");
		const what_if = await replayAudit(receipts, strict, toInput);
		expect(what_if.crossPolicy).toBe(3);

		const broken = [...receipts];
		broken.splice(1, 1);
		expect(await replayAudit(broken, strict, toInput)).toMatchObject({ deterministic: false, replayed: 0 });
	});
});

describe("flightplan + beacon", () => {
	it("verifies stage by stage and hot-swaps only verified bytes", async () => {
		const publisher = await createSigningIdentity();
		const bundle = await signFlightplanBundle(publisher, { id: "gate-strict", version: "1.2.0", profile: "strict", cohorts: ["island-enterprise"], wasm: strictWasm });
		expect(parseFlightplanBundle(bundle).violations).toEqual([]);
		const trusted = { trustedPublishers: new Set([publisher.kid]) };
		expect(await verifyFlightplanBundle(bundle, { trustedPublishers: new Set() })).toMatchObject({ ok: false, stage: "trust" });
		expect(await verifyFlightplanBundle({ ...bundle, manifest: { ...bundle.manifest, profile: "baseline" } }, trusted)).toMatchObject({ ok: false, stage: "signature" });
		expect(await verifyFlightplanBundle({ ...bundle, wasmB64: bundle.wasmB64.slice(4) }, trusted)).toMatchObject({ ok: false, stage: "digest" });
		expect(await verifyFlightplanBundle(bundle, { ...trusted, cohort: "standard-chromium" })).toMatchObject({ ok: false, stage: "cohort" });
		expect(await verifyFlightplanBundle({ manifest: {} }, trusted)).toMatchObject({ ok: false, stage: "parse" });
		expect(await verifyFlightplanBundle(bundle, { ...trusted, schemaCheck: () => ({ valid: false, violations: ["nope"] }) })).toMatchObject({ ok: false, stage: "schema" });
		expect(parseFlightplanBundle({ ...bundle, publisherJwk: { ...bundle.publisherJwk, d: "x" } }).violations).toContain("publisherJwk carries private key material");

		const host = (await InProcessEnclaveHost.start(baseline)).host;
		const staged = await stageHotSwap(bundle, host, { ...trusted, cohort: "island-enterprise" });
		expect(staged.ok).toBe(true);
		expect((await host.status()).policy?.sha256).toBe(bundle.manifest.policySha256);
	});

	it("beacon polls a static edge, applies once, and never trusts the transport", async () => {
		const publisher = await createSigningIdentity();
		const v1 = await signFlightplanBundle(publisher, { id: "gate", version: "1.0.0", profile: "baseline", cohorts: ["standard-chromium"], wasm: new Uint8Array(baseline.bytes) });
		const v2 = await signFlightplanBundle(publisher, { id: "gate", version: "1.1.0", profile: "strict", cohorts: ["standard-chromium"], wasm: strictWasm });
		const files = new Map<string, unknown>([
			["https://edge.test/registry/v1/index.json", { bundles: [v1.manifest, v2.manifest] }],
			["https://edge.test/registry/v1/bundles/gate/1.1.0.json", v2],
		]);
		const requested: string[] = [];
		const get = async (url: string) => {
			requested.push(url);
			return { ok: files.has(url), status: files.has(url) ? 200 : 404, json: async () => files.get(url) };
		};
		expect(pickManifest({ bundles: [v1.manifest, v2.manifest] }, "standard-chromium")?.version).toBe("1.1.0");
		const host = (await InProcessEnclaveHost.start(baseline)).host;
		let active: string | null = baseline.expectedSha256;
		const beacon = createBeacon({
			source: staticEdgeSource("https://edge.test/registry/v1/", get),
			host,
			cohort: "standard-chromium",
			verify: { trustedPublishers: new Set([publisher.kid]) },
			activeSha256: () => active,
		});
		const first = await beacon.tick();
		expect(first.kind).toBe("applied");
		active = (await host.status()).policy!.sha256;
		expect(await beacon.tick()).toMatchObject({ kind: "unchanged" });

		files.set("https://edge.test/registry/v1/bundles/gate/1.1.0.json", { ...v2, wasmB64: v1.wasmB64 });
		active = null;
		expect(await beacon.tick()).toMatchObject({ kind: "rejected", result: { stage: "digest" } });
		files.delete("https://edge.test/registry/v1/index.json");
		expect(await beacon.tick()).toMatchObject({ kind: "source_error" });
		expect(requested.every((u) => u.startsWith("https://edge.test/registry/v1/"))).toBe(true);
	});
});

describe("tide", () => {
	it("exports signed Merkle-committed segments that link across compaction", async () => {
		const { receipts } = await hostWithReceipts();
		const device = await createSigningIdentity();
		const plan = planCompaction(receipts, 1);
		expect(plan.export.length).toBe(receipts.length - 1);
		expect(plan.retain[0]!.prevHash).toBe(plan.export[plan.export.length - 1]!.receiptHash);
		const seg1 = await exportTideBundle(plan.export, device, "standard-chromium", "2026-12-14T00:00:00.000Z");
		const seg2 = await exportTideBundle(plan.retain, device, "standard-chromium", "2026-12-14T00:01:00.000Z");
		expect(seg1.anchor).toBe(GENESIS_HASH);
		expect(await verifyTideBundle(seg1)).toMatchObject({ ok: true });
		expect(await verifyTideBundle(seg2)).toMatchObject({ ok: true });
		expect(segmentsLink([seg1, seg2])).toBe(true);
		expect(segmentsLink([seg2, seg1])).toBe(false);

		expect((await verifyTideBundle({ ...seg1, count: 99 })).failures).toEqual(expect.arrayContaining(["segment signature does not verify", "count does not match the receipts carried"]));
		expect((await verifyTideBundle({ ...seg1, receipts: seg1.receipts.slice(0, 1) })).ok).toBe(false);
		expect(await verifyTideBundle(null)).toMatchObject({ ok: false });
		await expect(exportTideBundle([], device, "standard-chromium")).rejects.toThrow(/nothing/);
		expect(() => planCompaction(receipts, -1)).toThrow();
	});
});
