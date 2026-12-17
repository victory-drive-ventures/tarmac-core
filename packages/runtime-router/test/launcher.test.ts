// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import raw from "../config/models.manifest.json";
import { admissible, planLaunch, sizing, validateLaunchPlan, validateManifest, type DeviceProfile, type ModelEntry } from "../src/index";

const manifest = validateManifest(raw);
const model = (id: string): ModelEntry => {
	for (const t of Object.values(manifest.tiers)) for (const m of t.models) if (m.id === id) return m;
	throw new Error(id);
};
const dell16: DeviceProfile = { os: "windows", ram_gb: 16, ssd_total_gb: 512, ssd_free_gb: 240, gpu: { name: "Intel Iris Xe", vram_gb: null, backend: "vulkan" } };
const mbp64: DeviceProfile = { os: "macos", ram_gb: 64, ssd_total_gb: 1000, ssd_free_gb: 600, unified_memory: true, gpu: { name: "Apple M4 Max", vram_gb: null, backend: "metal" } };
const cpuOnly: DeviceProfile = { os: "linux", ram_gb: 8, ssd_total_gb: 256, ssd_free_gb: 100 };
const ports = manifest.loopback.allowed_ports;

describe("launcher planning", () => {
	it("manifest ships every model unpinned and with no invented signatures", () => {
		for (const t of Object.values(manifest.tiers)) for (const m of t.models) {
			expect(m.sha256).toBeNull();
			expect(m.oms_bundle ?? null).toBeNull();
		}
		expect(manifest.license_allowlist).toEqual(["Apache-2.0", "MIT"]);
		expect(manifest.tiers.tier_1_edge.quant?.gguf).toEqual(["Q4_K_M"]);
	});

	it("Apple Silicon: all layers on Metal, Flash Attention on, q8_0 K cache", () => {
		const p = planLaunch(manifest, mbp64, model("qwen3.8-72b"), { launcher: "llama.cpp", modelRef: "/models/q.gguf", platform: "darwin", arch: "arm64" });
		expect(p.accel).toBe("metal");
		expect(p.args).toEqual(expect.arrayContaining(["--n-gpu-layers", "all", "--flash-attn", "on", "--cache-type-k", "q8_0"]));
		expect(p.args.slice(0, 4)).toEqual(["--host", "127.0.0.1", "--port", "8080"]);
		// 64 GB * 0.7 = 44.8 GB headroom: V cache stays f16, larger batches
		expect(p.args).not.toContain("--cache-type-v");
		expect(p.args).toEqual(expect.arrayContaining(["--batch-size", "4096", "--ubatch-size", "1024"]));
		expect(validateLaunchPlan(p, ports)).toEqual({ ok: true });
	});

	it("16 GB Windows laptop on Vulkan: offload, FA auto, smaller context and batches", () => {
		const p = planLaunch(manifest, dell16, model("gemma-4-e4b-it"), { launcher: "llama.cpp", modelRef: "C:/models/g.gguf", platform: "win32", arch: "x64" });
		expect(p.accel).toBe("vulkan");
		expect(p.args).toEqual(expect.arrayContaining(["--flash-attn", "auto", "--ctx-size", "16384", "--batch-size", "1024", "--ubatch-size", "256"]));
		expect(p.args).not.toContain("--cache-type-v");
		expect(p.notes.join(" ")).toMatch(/needs Flash Attention/);
		expect(validateLaunchPlan(p, ports).ok).toBe(true);
	});

	it("DirectML-only GPU is planned on the Vulkan build, CUDA quantizes V under 32 GB", () => {
		const dml = planLaunch(manifest, { ...dell16, gpu: { name: "Adreno", vram_gb: null, backend: "directml" } }, model("granite-4.2-8b"), { launcher: "llama.cpp", modelRef: "m.gguf", platform: "win32", arch: "arm64" });
		expect(dml.accel).toBe("vulkan");
		expect(dml.notes[0]).toMatch(/DirectML/);
		const cuda = planLaunch(manifest, { ...dell16, gpu: { name: "RTX 4060", vram_gb: 8, backend: "cuda" } }, model("granite-4.2-8b"), { launcher: "llama.cpp", modelRef: "m.gguf", platform: "win32", arch: "x64" });
		expect(cuda.args).toEqual(expect.arrayContaining(["--flash-attn", "on", "--cache-type-v", "q8_0"]));
	});

	it("CPU only: no offload, Flash Attention off", () => {
		const p = planLaunch(manifest, cpuOnly, model("granite-4.2-8b"), { launcher: "llama.cpp", modelRef: "m.gguf", platform: "linux", arch: "x64" });
		expect(p.args).toEqual(expect.arrayContaining(["--n-gpu-layers", "0", "--flash-attn", "off"]));
	});

	it("Ollama binds through OLLAMA_HOST, vLLM only on Linux GPUs and never with remote code", () => {
		const o = planLaunch(manifest, mbp64, model("gemma-4-31b"), { launcher: "ollama", modelRef: "gemma4:31b", port: 11434, platform: "darwin", arch: "arm64" });
		expect(o.env.OLLAMA_HOST).toBe("127.0.0.1:11434");
		expect(o.env.OLLAMA_KV_CACHE_TYPE).toBe("q8_0");
		expect(validateLaunchPlan(o, ports).ok).toBe(true);
		expect(() => planLaunch(manifest, mbp64, model("gemma-4-31b"), { launcher: "vllm", modelRef: "m", platform: "darwin", arch: "arm64" })).toThrow(/vLLM/);
		const v = planLaunch(manifest, { ...cpuOnly, ram_gb: 128, gpu: { name: "H100", vram_gb: 80, backend: "cuda" } }, model("qwen3.8-72b"), { launcher: "vllm", modelRef: "/m", port: 8081, platform: "linux", arch: "x64" });
		expect(v.args).not.toContain("--trust-remote-code");
		expect(validateLaunchPlan(v, ports).ok).toBe(true);
	});

	it("sizing bands scale with headroom", () => {
		expect(sizing(11.2, 131072)).toEqual({ ctx: 16384, batch: 1024, ubatch: 256, quantV: true });
		expect(sizing(89.6, 262144)).toEqual({ ctx: 131072, batch: 8192, ubatch: 2048, quantV: false });
		expect(sizing(89.6, 32768).ctx).toBe(32768);
	});
});

describe("launch gate", () => {
	const ok = { launcher: "llama.cpp" as const, args: ["--host", "127.0.0.1", "--port", "8080"], env: {}, port: 8080, trust_remote_code: false as const };
	it.each([
		[{ args: ["--host", "0.0.0.0", "--port", "8080"] }, "launch_host_not_loopback"],
		[{ args: ["--host=::"] }, "launch_host_not_loopback"],
		[{ args: ["--host", "127.0.0.1,0.0.0.0"] }, "launch_host_not_loopback"],
		[{ args: ["--port", "8080"] }, "launch_host_not_loopback"],
		[{ args: ["--port", "8080", "--host"] }, "launch_host_not_loopback"],
		[{ launcher: "ollama" as const, args: ["serve"], env: { OLLAMA_HOST: "0.0.0.0:8080" } }, "launch_host_not_loopback"],
		[{ args: [...ok.args, "--trust-remote-code"] }, "launch_remote_code"],
		[{ env: { VLLM_TRUST_REMOTE_CODE: "true" } }, "launch_remote_code"],
		[{ trust_remote_code: true as unknown as false }, "launch_remote_code"],
		[{ port: 9931, args: ["--host", "127.0.0.1", "--port", "9931"] }, "launch_port_not_allowed"],
	])("refuses %j", (patch, code) => {
		const r = validateLaunchPlan({ ...ok, ...patch }, ports);
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.code).toBe(code);
	});
});

describe("admission", () => {
	it("needs a pin and an approved license", () => {
		const m = model("llama-3.3-70b-instruct");
		expect(admissible(manifest, m)).toEqual({ ok: false, reason: "unpinned" });
		expect(admissible(manifest, { ...m, sha256: "a".repeat(64) })).toEqual({ ok: false, reason: "license_unapproved" });
		expect(admissible(manifest, { ...m, sha256: "a".repeat(64), license: "MIT" })).toEqual({ ok: true, reason: "ok" });
	});
});
