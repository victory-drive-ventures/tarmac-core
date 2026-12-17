// SPDX-License-Identifier: Apache-2.0
/**
 * Hardware tiers and the device profile the probes write.
 *
 * The router is "zero-compute": it decides where a task runs (which local
 * model, on which loopback server or in-browser WebGPU worker) and never runs
 * anything remote itself. Tier selection is a pure function of the profile.
 */

export type TierId = "tier_1_edge" | "tier_2_mid" | "tier_3_pro" | "tier_4_vpc";
export const TIER_ORDER: readonly TierId[] = ["tier_1_edge", "tier_2_mid", "tier_3_pro", "tier_4_vpc"];

export interface ModelEntry {
	readonly id: string;
	readonly family: string;
	readonly active_params_b: number | null;
	readonly total_params_b?: number;
	readonly moe?: boolean;
	readonly ctx: number;
	readonly quant?: { readonly webllm?: string; readonly gguf?: string };
	readonly roles: readonly string[];
	/** SHA-256 hex of the exact weight artifact; null until an operator pins it. */
	readonly sha256: string | null;
	/** SPDX id (or LicenseRef-*) the operator recorded for these weights; null = not admitted. */
	readonly license?: string | null;
	/** Path/URI of the OpenSSF Model Signing (OMS) bundle checked at pin time; null until pinned. */
	readonly oms_bundle?: string | null;
}

export const QUANTS = ["Q4_K_M", "Q5_K_M", "Q8_0"] as const;
export type GgufQuant = (typeof QUANTS)[number];

export interface TierEntry {
	readonly rank: number;
	readonly min_ram_gb?: number;
	readonly max_ram_gb?: number;
	readonly min_ssd_gb?: number;
	readonly min_ssd_free_gb?: number;
	readonly max_active_params_b: number;
	readonly safe_headroom_gb?: number;
	readonly enterprise_vpc?: boolean;
	/** Quantizations allowed on this tier (GGUF for llama.cpp/Ollama, MLC for WebLLM). */
	readonly quant?: { readonly gguf: readonly GgufQuant[]; readonly webllm: readonly string[] };
	readonly models: readonly ModelEntry[];
}

export interface ModelsManifest {
	readonly version: 1;
	readonly safe_headroom_ratio: number;
	/** Licenses admitted without explicit operator approval (default Apache-2.0, MIT). */
	readonly license_allowlist?: readonly string[];
	readonly loopback: { readonly host: "127.0.0.1"; readonly allowed_ports: readonly number[] };
	readonly tiers: Readonly<Record<TierId, TierEntry>>;
}

export interface DeviceProfile {
	readonly os: "windows" | "macos" | "linux" | "unknown";
	readonly ram_gb: number;
	readonly ssd_total_gb: number | null;
	readonly ssd_free_gb: number;
	readonly unified_memory?: boolean;
	readonly gpu?: { readonly name: string; readonly vram_gb: number | null; readonly backend: "metal" | "cuda" | "vulkan" | "directml" | "cpu" };
	readonly webgpu?: { readonly max_buffer_size: number; readonly max_storage_buffer_binding_size: number } | null;
	/** Set only by an operator, never by a probe. */
	readonly enterprise_vpc?: boolean;
}

export function validateManifest(m: unknown): ModelsManifest {
	const x = m as ModelsManifest;
	if (!x || x.version !== 1) throw new Error("models manifest: version must be 1");
	if (x.loopback?.host !== "127.0.0.1") throw new Error("models manifest: loopback host must be 127.0.0.1");
	if (!(x.safe_headroom_ratio > 0 && x.safe_headroom_ratio <= 1)) throw new Error("models manifest: safe_headroom_ratio must be in (0, 1]");
	const seen = new Set<string>();
	for (const t of TIER_ORDER) {
		const tier = x.tiers?.[t];
		if (!tier || !Array.isArray(tier.models)) throw new Error(`models manifest: missing tier ${t}`);
		for (const q of tier.quant?.gguf ?? []) if (!(QUANTS as readonly string[]).includes(q)) throw new Error(`models manifest: ${t} quant ${q} not in ${QUANTS.join(", ")}`);
		for (const model of tier.models) {
			if (seen.has(model.id)) throw new Error(`models manifest: duplicate model ${model.id}`);
			seen.add(model.id);
			if (typeof model.family !== "string" || model.family === "") throw new Error(`models manifest: ${model.id} has no family`);
			if (model.sha256 !== null && !/^[0-9a-f]{64}$/.test(model.sha256)) throw new Error(`models manifest: ${model.id} sha256 must be 64 hex chars or null`);
			if (model.license !== undefined && model.license !== null && (typeof model.license !== "string" || model.license === "")) throw new Error(`models manifest: ${model.id} license must be an SPDX id or null`);
			if (model.oms_bundle !== undefined && model.oms_bundle !== null && typeof model.oms_bundle !== "string") throw new Error(`models manifest: ${model.id} oms_bundle must be a path or null`);
			if (model.active_params_b !== null && model.active_params_b > tier.max_active_params_b) throw new Error(`models manifest: ${model.id} exceeds its tier's active-param cap`);
		}
	}
	return x;
}

/** The highest tier the device qualifies for. tier_4 needs an operator flag. */
export function selectTier(manifest: ModelsManifest, p: DeviceProfile): TierId {
	if (p.enterprise_vpc === true) return "tier_4_vpc";
	const mem = Math.max(p.ram_gb, p.gpu?.vram_gb ?? 0);
	const pro = manifest.tiers.tier_3_pro;
	const mid = manifest.tiers.tier_2_mid;
	if (mem >= (pro.min_ram_gb ?? Infinity)) return "tier_3_pro";
	if (mem >= (mid.min_ram_gb ?? Infinity)) return "tier_2_mid";
	return "tier_1_edge";
}

/** Memory the router may plan against: ratio of RAM (e.g. 16 GB * 0.7 = 11.2 GB). */
export function safeHeadroomGb(manifest: ModelsManifest, p: DeviceProfile): number {
	return Math.round(p.ram_gb * manifest.safe_headroom_ratio * 10) / 10;
}

/** Models usable on this device: at or below its tier, inside the param cap. */
export function eligibleModels(manifest: ModelsManifest, p: DeviceProfile): readonly (ModelEntry & { readonly tier: TierId })[] {
	const top = selectTier(manifest, p);
	const cap = manifest.tiers[top].max_active_params_b;
	const ssdOk = p.ssd_free_gb >= (manifest.tiers.tier_1_edge.min_ssd_free_gb ?? 0);
	if (!ssdOk) return [];
	return TIER_ORDER.slice(0, TIER_ORDER.indexOf(top) + 1)
		.filter((t) => t !== "tier_4_vpc" || top === "tier_4_vpc")
		.flatMap((t) => manifest.tiers[t].models.map((m) => ({ ...m, tier: t })))
		.filter((m) => m.active_params_b === null ? top === "tier_4_vpc" : m.active_params_b <= cap);
}

/** Two models from the same family may never author and check the same patch. */
export function checkerSeparated(author: Pick<ModelEntry, "family">, checker: Pick<ModelEntry, "family">): boolean {
	return author.family.toLowerCase() !== checker.family.toLowerCase();
}

/** Weights may load only when pinned (SHA-256) and under an approved license. */
export function admissible(manifest: ModelsManifest, model: ModelEntry): { readonly ok: boolean; readonly reason: "ok" | "unpinned" | "license_unapproved" } {
	if (!model.sha256) return { ok: false, reason: "unpinned" };
	const allow = manifest.license_allowlist ?? ["Apache-2.0", "MIT"];
	if (!model.license || !allow.includes(model.license)) return { ok: false, reason: "license_unapproved" };
	return { ok: true, reason: "ok" };
}
