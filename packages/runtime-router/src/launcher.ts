// SPDX-License-Identifier: Apache-2.0
/**
 * Local model launcher plans (zero-compute: this module only builds and checks
 * command lines; it never spawns anything).
 *
 * planLaunch() turns a device profile + a manifest model into the exact command,
 * arguments and environment for llama.cpp's llama-server, Ollama or vLLM, tuned
 * to the device:
 *   - Apple Silicon (darwin/arm64, Metal, unified memory): every layer on the
 *     GPU (-ngl all) and Flash Attention on.
 *   - Windows/Linux with CUDA or Vulkan: every layer on the GPU, Flash Attention
 *     on for CUDA, auto for Vulkan. DirectML is an ONNX Runtime provider, not a
 *     llama.cpp backend, so a DirectML-only device is planned on the Vulkan build.
 *   - CPU only: no offload.
 *   - KV cache: K quantized to q8_0 always; V also q8_0 (needs Flash Attention)
 *     when the safe headroom is under 32 GB. Context, batch and micro-batch scale
 *     with the headroom (70 % of memory by default) so the model, its KV cache and
 *     the OS all fit without swapping or WebGPU device loss.
 *
 * validateLaunchPlan() is the hard gate the host runs before spawning: the server
 * must bind exactly 127.0.0.1 on an allowed port, and remote code execution
 * (the trust-remote-code switch, in any spelling) is refused. The same rules exist
 * in Rego (data.tarmac.model_router.launcher_decision).
 */

import type { DeviceProfile, ModelEntry, ModelsManifest } from "./manifest";
import { safeHeadroomGb } from "./manifest";

export type LauncherKind = "llama.cpp" | "ollama" | "vllm";
export type Accel = "metal" | "cuda" | "vulkan" | "cpu";

export interface LaunchPlan {
	readonly launcher: LauncherKind;
	readonly command: string;
	readonly args: readonly string[];
	readonly env: Readonly<Record<string, string>>;
	readonly host: "127.0.0.1";
	readonly port: number;
	readonly accel: Accel;
	readonly ctx: number;
	readonly trust_remote_code: false;
	readonly notes: readonly string[];
}

export interface PlanOptions {
	readonly launcher: LauncherKind;
	/** Local path to the GGUF (llama.cpp), model tag (Ollama) or directory (vLLM). */
	readonly modelRef: string;
	readonly port?: number;
	/** Defaults to the profile; injectable for tests. */
	readonly platform?: string;
	readonly arch?: string;
}

/** Which accelerator llama.cpp should use on this device. */
export function accelFor(p: DeviceProfile, platform: string, arch: string): { accel: Accel; note?: string } {
	if (platform === "darwin" && arch === "arm64") return { accel: "metal" };
	const backend = p.gpu?.backend ?? "cpu";
	if (backend === "metal") return { accel: "metal" };
	if (backend === "cuda") return { accel: "cuda" };
	if (backend === "vulkan") return { accel: "vulkan" };
	if (backend === "directml") return { accel: "vulkan", note: "DirectML is an ONNX Runtime provider; llama.cpp is planned on its Vulkan build for this GPU." };
	return { accel: "cpu" };
}

/** Context, batch and micro-batch scaled to the safe headroom (GB). */
export function sizing(headroomGb: number, modelCtx: number): { ctx: number; batch: number; ubatch: number; quantV: boolean } {
	const band = headroomGb < 12 ? 0 : headroomGb < 32 ? 1 : headroomGb < 64 ? 2 : 3;
	const ctxCap = [16_384, 32_768, 65_536, 131_072][band]!;
	return {
		ctx: Math.min(modelCtx, ctxCap),
		batch: [1024, 2048, 4096, 8192][band]!,
		ubatch: [256, 512, 1024, 2048][band]!,
		quantV: band < 2,
	};
}

export function planLaunch(manifest: ModelsManifest, profile: DeviceProfile, model: ModelEntry, options: PlanOptions): LaunchPlan {
	const platform = options.platform ?? (profile.os === "macos" ? "darwin" : profile.os === "windows" ? "win32" : "linux");
	const arch = options.arch ?? (profile.unified_memory ? "arm64" : "x64");
	const port = options.port ?? manifest.loopback.allowed_ports[0]!;
	const headroom = safeHeadroomGb(manifest, profile);
	const { accel, note } = accelFor(profile, platform, arch);
	const s = sizing(headroom, model.ctx);
	const notes: string[] = note ? [note] : [];
	const fa = accel === "cpu" ? "off" : accel === "vulkan" ? "auto" : "on";

	if (options.launcher === "llama.cpp") {
		const args = [
			"--host", "127.0.0.1",
			"--port", String(port),
			"--model", options.modelRef,
			"--n-gpu-layers", accel === "cpu" ? "0" : "all",
			"--flash-attn", fa,
			"--ctx-size", String(s.ctx),
			"--batch-size", String(s.batch),
			"--ubatch-size", String(s.ubatch),
			"--cache-type-k", "q8_0",
			...(s.quantV && fa === "on" ? ["--cache-type-v", "q8_0"] : []),
			"--parallel", "1",
			"--no-webui",
		];
		if (s.quantV && fa !== "on") notes.push("V cache left at f16: a quantized V cache needs Flash Attention on.");
		return { launcher: "llama.cpp", command: "llama-server", args, env: {}, host: "127.0.0.1", port, accel, ctx: s.ctx, trust_remote_code: false, notes };
	}
	if (options.launcher === "ollama") {
		const env = {
			OLLAMA_HOST: `127.0.0.1:${port}`,
			OLLAMA_FLASH_ATTENTION: fa === "off" ? "0" : "1",
			OLLAMA_KV_CACHE_TYPE: "q8_0",
			OLLAMA_CONTEXT_LENGTH: String(s.ctx),
			OLLAMA_NUM_PARALLEL: "1",
			OLLAMA_ORIGINS: "http://127.0.0.1",
		};
		notes.push(`then: ollama run ${options.modelRef} (pull only digests pinned in the manifest)`);
		return { launcher: "ollama", command: "ollama", args: ["serve"], env, host: "127.0.0.1", port, accel, ctx: s.ctx, trust_remote_code: false, notes };
	}
	// vLLM serves on CUDA/ROCm Linux; it is not planned on Windows or Apple Silicon.
	if (platform !== "linux" || (accel !== "cuda" && accel !== "vulkan")) throw new Error(`launcher: vLLM is not supported on ${platform}/${accel}; use llama.cpp or Ollama`);
	const args = ["serve", options.modelRef, "--host", "127.0.0.1", "--port", String(port), "--max-model-len", String(s.ctx), "--gpu-memory-utilization", String(manifest.safe_headroom_ratio)];
	return { launcher: "vllm", command: "vllm", args, env: {}, host: "127.0.0.1", port, accel, ctx: s.ctx, trust_remote_code: false, notes };
}

export type LaunchCheck = { readonly ok: true } | { readonly ok: false; readonly code: "launch_host_not_loopback" | "launch_port_not_allowed" | "launch_remote_code" | "launch_unknown"; readonly detail: string };

const HOST_FLAGS = new Set(["--host", "--bind", "--listen"]);

/** Hard gate before spawn. Rejects any bind other than exactly 127.0.0.1 and any remote-code switch. */
export function validateLaunchPlan(plan: Pick<LaunchPlan, "launcher" | "args" | "env" | "port" | "trust_remote_code">, allowedPorts: readonly number[]): LaunchCheck {
	if (!["llama.cpp", "ollama", "vllm"].includes(plan.launcher)) return { ok: false, code: "launch_unknown", detail: String(plan.launcher) };
	if ((plan.trust_remote_code as boolean) !== false) return { ok: false, code: "launch_remote_code", detail: "trust_remote_code must be false" };
	const args = [...plan.args];
	for (let i = 0; i < args.length; i++) {
		const a = args[i]!;
		const [flag, inline] = a.includes("=") ? [a.slice(0, a.indexOf("=")), a.slice(a.indexOf("=") + 1)] : [a, undefined];
		if (/trust[-_]remote[-_]code/i.test(flag)) return { ok: false, code: "launch_remote_code", detail: a };
		if (HOST_FLAGS.has(flag)) {
			const v = inline ?? args[i + 1];
			if (v !== "127.0.0.1") return { ok: false, code: "launch_host_not_loopback", detail: `${flag} ${v ?? "(missing)"}` };
		}
	}
	const hostEnv = plan.env.OLLAMA_HOST;
	if (hostEnv !== undefined && hostEnv !== `127.0.0.1:${plan.port}`) return { ok: false, code: "launch_host_not_loopback", detail: `OLLAMA_HOST=${hostEnv}` };
	for (const [k, v] of Object.entries(plan.env)) if (/trust[-_]remote[-_]code/i.test(k) && v !== "0" && v.toLowerCase() !== "false") return { ok: false, code: "launch_remote_code", detail: `${k}=${v}` };
	const binds = args.some((a) => HOST_FLAGS.has(a.split("=")[0]!)) || hostEnv !== undefined;
	if (!binds) return { ok: false, code: "launch_host_not_loopback", detail: "no explicit 127.0.0.1 bind (defaults vary by version)" };
	if (!allowedPorts.includes(plan.port)) return { ok: false, code: "launch_port_not_allowed", detail: String(plan.port) };
	return { ok: true };
}
