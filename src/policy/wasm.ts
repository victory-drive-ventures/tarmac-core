// SPDX-License-Identifier: Apache-2.0
/**
 * Compiled Rego (opa build -t wasm) loaded from bytes the host hands in.
 *
 * Deliberately takes an ArrayBuffer, never a URL: the core data path makes
 * zero network calls (Semgrep `tarmac-core-no-network`). Where the bytes come
 * from -- the build pipeline, a dev HMR push, or a registry bundle that has
 * already passed signature verification -- is the host's concern.
 */

import { loadPolicy } from "@open-policy-agent/opa-wasm";
import { sha256Hex } from "../crypto";
import type { BlastRadius, GateDecision, GateStatus, PolicyProvider } from "../interfaces";

interface LoadedOpaPolicy {
	evaluate(input: unknown, entrypoint?: string | number): Array<{ result: unknown }> | null | undefined;
}

export async function createWasmPolicy<T = unknown>(
	bytes: ArrayBuffer,
	entrypoint: string,
): Promise<PolicyProvider<T>> {
	const sha256 = await sha256Hex(bytes);
	const policy = (await loadPolicy(bytes)) as unknown as LoadedOpaPolicy;
	return {
		entrypoint,
		sha256,
		evaluate(input: unknown): T | undefined {
			const rs = policy.evaluate(input, entrypoint);
			return rs && rs.length > 0 ? (rs[0]!.result as T) : undefined;
		},
	};
}

const STATUSES = new Set<GateStatus>(["ALLOW", "DENY", "STEP_UP"]);
const RADII = new Set<BlastRadius>(["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);

/** Fail-closed normalization of whatever the gate entrypoint returned. An
 * ALLOW is only honored when the result is well-formed in every field. */
export function toGateDecision(raw: unknown): GateDecision {
	const deny = (code: string, reason: string): GateDecision => ({
		allow: false,
		status: "DENY",
		reason_code: code,
		reason,
		blast_radius: "HIGH",
		profile: "unknown",
	});
	if (raw === undefined) return deny("policy_no_result", "Policy produced no result for this input.");
	if (raw === null || typeof raw !== "object") return deny("policy_malformed_result", "Policy result is not an object.");
	const r = raw as Record<string, unknown>;
	if (
		typeof r.allow !== "boolean" ||
		!STATUSES.has(r.status as GateStatus) ||
		typeof r.reason_code !== "string" ||
		!RADII.has(r.blast_radius as BlastRadius) ||
		(r.allow === true) !== (r.status === "ALLOW")
	) {
		return deny("policy_malformed_result", "Policy result failed shape validation.");
	}
	return {
		allow: r.allow,
		status: r.status as GateStatus,
		reason_code: r.reason_code,
		reason: typeof r.reason === "string" ? r.reason : "",
		blast_radius: r.blast_radius as BlastRadius,
		profile: typeof r.profile === "string" ? r.profile : "unknown",
	};
}

/** Warm benchmark: mean microseconds over `n` evaluations. A single call is
 * usually below timer resolution, so a batch is timed and averaged. */
export function benchmarkPolicy(policy: PolicyProvider, input: unknown, n = 2000): number {
	for (let i = 0; i < 50; i++) policy.evaluate(input);
	const t0 = performance.now();
	for (let i = 0; i < n; i++) policy.evaluate(input);
	return Math.round(((performance.now() - t0) * 1000 * 100) / n) / 100;
}

/** Rolling window of per-call latencies (microseconds). */
export class LatencyWindow {
	private readonly values: number[] = [];
	private total = 0;
	private readonly size: number;
	constructor(size = 256) {
		this.size = size;
	}

	record(us: number): void {
		this.values.push(us);
		this.total++;
		if (this.values.length > this.size) this.values.shift();
	}

	stats() {
		const sorted = [...this.values].sort((a, b) => a - b);
		const pick = (q: number) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))]! : 0);
		return {
			samples: this.total,
			lastUs: this.values[this.values.length - 1] ?? 0,
			p50Us: pick(0.5),
			p99Us: pick(0.99),
			maxUs: sorted[sorted.length - 1] ?? 0,
		};
	}
}
