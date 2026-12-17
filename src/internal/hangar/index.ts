// SPDX-License-Identifier: Apache-2.0
/**
 * hangar: offline OPA/Rego policy unit tests and deterministic audit replay.
 *
 * Both run against a compiled policy (PolicyProvider) with no network and
 * no clock: the same inputs always give the same report, so a report can be
 * re-derived by an auditor from the receipts and the policy bytes alone.
 *
 *   runPolicyCases  table-driven cases against a compiled entrypoint
 *   replayAudit     verify a receipt chain, then re-evaluate every decision
 *                   receipt and report any decision that the policy would
 *                   now make differently
 */

import { canonicalStringify } from "../../crypto";
import type { GateDecision, PolicyProvider, Receipt } from "../../interfaces";
import { verifyChain, type ChainVerification } from "../../receipts";
import { toGateDecision } from "../../policy/wasm";

export interface PolicyCase {
	readonly name: string;
	readonly input: unknown;
	/** Fields the decision must contain (deep-equal per field). */
	readonly expect: Readonly<Record<string, unknown>>;
}

export interface CaseResult {
	readonly name: string;
	readonly pass: boolean;
	readonly actual: unknown;
	readonly mismatches: readonly string[];
}

export interface CaseReport {
	readonly policySha256: string;
	readonly passed: number;
	readonly failed: number;
	readonly results: readonly CaseResult[];
}

export function runPolicyCases(policy: PolicyProvider, cases: readonly PolicyCase[]): CaseReport {
	const results = cases.map((c): CaseResult => {
		let actual: unknown;
		try {
			actual = policy.evaluate(c.input);
		} catch (error) {
			return { name: c.name, pass: false, actual: undefined, mismatches: [`evaluation threw: ${String(error)}`] };
		}
		const obj = (actual ?? {}) as Record<string, unknown>;
		const mismatches = Object.entries(c.expect)
			.filter(([k, v]) => canonicalStringify(obj[k]) !== canonicalStringify(v))
			.map(([k, v]) => `${k}: expected ${canonicalStringify(v)}, got ${canonicalStringify(obj[k])}`);
		return { name: c.name, pass: actual !== undefined && mismatches.length === 0, actual, mismatches };
	});
	const passed = results.filter((r) => r.pass).length;
	return { policySha256: policy.sha256, passed, failed: results.length - passed, results };
}

export interface ReplayDivergence {
	readonly seq: number;
	readonly recorded: { readonly decision: string; readonly reasonCode: string };
	readonly replayed: { readonly decision: string; readonly reasonCode: string };
}

export interface ReplayReport {
	readonly chain: ChainVerification;
	/** Decision receipts re-evaluated. */
	readonly replayed: number;
	/** Decision receipts recorded under a different policy digest than the one replayed. */
	readonly crossPolicy: number;
	readonly divergences: readonly ReplayDivergence[];
	/** True when the chain verified and no decision diverged. */
	readonly deterministic: boolean;
}

/**
 * Rebuilds a gate input from a receipt. Receipts carry only metadata, so
 * the caller supplies what a receipt cannot (connector trust, manifest
 * validity) through `connector`.
 */
export type ReceiptInputMapper = (receipt: Receipt) => unknown;

export function defaultReceiptInput(connector: (id: string | null) => { kind: string; trust: string }): ReceiptInputMapper {
	return (r) => ({
		action: r.payload.action,
		connector: { id: r.payload.connector, ...connector(r.payload.connector) },
		tool: r.payload.tool,
		taint_lineage: [...r.payload.taint],
		manifest_valid: true,
	});
}

export async function replayAudit(receipts: readonly Receipt[], policy: PolicyProvider, toInput: ReceiptInputMapper): Promise<ReplayReport> {
	const chain = await verifyChain(receipts);
	if (!chain.ok) return { chain, replayed: 0, crossPolicy: 0, divergences: [], deterministic: false };
	const divergences: ReplayDivergence[] = [];
	let replayed = 0;
	let crossPolicy = 0;
	for (const r of receipts) {
		if (r.payload.kind !== "decision") continue;
		replayed++;
		if (r.payload.policySha256 !== policy.sha256) crossPolicy++;
		const d: GateDecision = toGateDecision(policy.evaluate(toInput(r)));
		if (d.status !== r.payload.decision || d.reason_code !== r.payload.reasonCode) {
			divergences.push({
				seq: r.payload.seq,
				recorded: { decision: r.payload.decision, reasonCode: r.payload.reasonCode },
				replayed: { decision: d.status, reasonCode: d.reason_code },
			});
		}
	}
	return { chain, replayed, crossPolicy, divergences, deterministic: divergences.length === 0 };
}

export * from "./windtunnel";
export * from "./replayer";
