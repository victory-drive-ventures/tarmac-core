// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import raw from "../config/models.manifest.json";
import {
	assertLoopbackUrl,
	checkerSeparated,
	eligibleModels,
	LoopbackInferenceClient,
	modelDigest,
	probeWebGpu,
	safeHeadroomGb,
	selectTier,
	validateManifest,
	WebLLMEnclaveWorker,
	type DeviceProfile,
	type ModelEntry,
	type Transport,
} from "../src/index";

const manifest = validateManifest(raw);
const edge: DeviceProfile = { os: "windows", ram_gb: 16, ssd_total_gb: 512, ssd_free_gb: 120 };

describe("manifest and tiers", () => {
	it("ships every model unpinned and within its tier cap", () => {
		for (const t of Object.values(manifest.tiers)) for (const m of t.models) expect(m.sha256).toBeNull();
	});

	it("selects tiers from memory, and tier 4 only by operator flag", () => {
		expect(selectTier(manifest, edge)).toBe("tier_1_edge");
		expect(selectTier(manifest, { ...edge, ram_gb: 48 })).toBe("tier_2_mid");
		expect(selectTier(manifest, { ...edge, ram_gb: 128, unified_memory: true })).toBe("tier_3_pro");
		expect(selectTier(manifest, { ...edge, ram_gb: 512 })).toBe("tier_3_pro");
		expect(selectTier(manifest, { ...edge, enterprise_vpc: true })).toBe("tier_4_vpc");
		expect(safeHeadroomGb(manifest, edge)).toBe(11.2);
	});

	it("limits a 16 GB device to <=9B active params and refuses below the SSD floor", () => {
		const ids = eligibleModels(manifest, edge).map((m) => m.id);
		expect(ids).toContain("gemma-4-e4b-it");
		expect(ids).not.toContain("qwen3.8-27b");
		expect(eligibleModels(manifest, { ...edge, ssd_free_gb: 10 })).toEqual([]);
	});

	it("enforces cross-family checker separation", () => {
		expect(checkerSeparated({ family: "gemma-4" }, { family: "granite-4.2" })).toBe(true);
		expect(checkerSeparated({ family: "Qwen-4" }, { family: "qwen-4" })).toBe(false);
	});
});

describe("LoopbackInferenceClient", () => {
	it("accepts only http://127.0.0.1 on allowed ports", () => {
		expect(() => assertLoopbackUrl("http://127.0.0.1:8080/v1", [8080])).not.toThrow();
		for (const bad of ["http://localhost:8080/", "http://169.254.169.254/", "https://127.0.0.1:8080/", "http://127.0.0.1:9000/", "http://gpu.internal:8080/", "http://u:p@127.0.0.1:8080/", "http://[::1]:8080/"]) {
			expect(() => assertLoopbackUrl(bad, [8080])).toThrow();
		}
	});

	it("posts an OpenAI-style chat request through the injected transport", async () => {
		const seen: string[] = [];
		const transport: Transport = async (url, init) => {
			seen.push(url);
			expect(JSON.parse(init.body).model).toBe("gemma-4-e4b-it");
			return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: "hi" } }] }) };
		};
		const c = new LoopbackInferenceClient({ port: 8080, allowedPorts: [8080], transport });
		expect(await c.chat("gemma-4-e4b-it", [{ role: "user", content: "x" }])).toBe("hi");
		expect(seen).toEqual(["http://127.0.0.1:8080/v1/chat/completions"]);
		expect(() => new LoopbackInferenceClient({ port: 1, allowedPorts: [8080], transport })).toThrow();
	});
});

describe("WebGPU probe", () => {
	it("requests up to 1 GiB buffers, capped by the adapter", async () => {
		let asked: Record<string, number> | undefined;
		const gpu = {
			requestAdapter: async () => ({
				limits: { maxBufferSize: 4 * 2 ** 30, maxStorageBufferBindingSize: 2 ** 31 },
				requestDevice: async (d?: { requiredLimits?: Record<string, number> }) => {
					asked = d?.requiredLimits;
					return { limits: { maxBufferSize: asked!.maxBufferSize!, maxStorageBufferBindingSize: asked!.maxStorageBufferBindingSize! } };
				},
			}),
		};
		const p = await probeWebGpu(gpu);
		expect(asked).toEqual({ maxBufferSize: 2 ** 30, maxStorageBufferBindingSize: 2 ** 30 });
		expect(p.gigabyte_buffers).toBe(true);
		expect((await probeWebGpu(undefined)).supported).toBe(false);
	});
});

describe("WebLLMEnclaveWorker", () => {
	const shards = new Map([["params_0.bin", new Uint8Array([1, 2, 3])], ["params_1.bin", new Uint8Array([4, 5])]]);
	const hex = async (b: Uint8Array) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", b.slice())), (x) => x.toString(16).padStart(2, "0")).join("");
	const source = { shards: async () => shards };
	const factory = async () => ({ chat: async () => "ok", unload: async () => {} });

	it("loads only pinned weights whose shard digests match (SRI)", async () => {
		const digests: Record<string, string> = {};
		for (const [k, v] of shards) digests[k] = await hex(v);
		const model: ModelEntry = { id: "m", family: "gemma-4", active_params_b: 4, ctx: 1, roles: [], sha256: await modelDigest(digests) };
		const w = new WebLLMEnclaveWorker(source, factory);
		await expect(w.load({ ...model, sha256: null })).rejects.toThrow(/not pinned/);
		await expect(w.load({ ...model, sha256: "0".repeat(64) })).rejects.toThrow(/do not match/);
		expect((await w.load(model)).modelId).toBe("m");
		expect(await w.chat([{ role: "user", content: "x" }])).toBe("ok");
	});

	it("binds an attestation quote to the model digest and nonce", async () => {
		const digests: Record<string, string> = {};
		for (const [k, v] of shards) digests[k] = await hex(v);
		const model: ModelEntry = { id: "m", family: "gemma-4", active_params_b: 4, ctx: 1, roles: [], sha256: await modelDigest(digests) };
		const good = new WebLLMEnclaveWorker(source, factory, async (binding) => ({ scheme: "tpm2", binding, quote: "q" }));
		expect((await good.load(model, "n1")).attestation?.scheme).toBe("tpm2");
		await expect(good.load(model)).rejects.toThrow(/nonce/);
		const bad = new WebLLMEnclaveWorker(source, factory, async () => ({ scheme: "tpm2", binding: "other", quote: "q" }));
		await expect(bad.load(model, "n1")).rejects.toThrow(/bound to something else/);
	});
});
