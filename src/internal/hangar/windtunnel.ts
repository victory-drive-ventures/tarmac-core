// SPDX-License-Identifier: Apache-2.0
/**
 * Tarmac Windtunnel: deterministic what-if replay of a candidate policy
 * against recorded receipts, off the main thread in a WebWorker.
 *
 * Before a new policy bundle is staged, the Windtunnel replays every
 * decision receipt of a verified chain through the policy that made it
 * (baseline) and through the candidate, and reports each decision the
 * candidate would flip:
 *
 *   tightened  ALLOW -> DENY / STEP_UP  (safe direction, may break work)
 *   loosened   DENY / STEP_UP -> ALLOW  (needs review before rollout)
 *   recoded    same status, different reason code
 *
 * Determinism: no clock, no randomness, no I/O. Receipts are replayed in
 * seq order and the report carries `reportSha256` = SHA-256 of its own
 * canonical body, so two runs on the same receipts and policy bytes, on
 * any machine, give byte-identical reports an auditor can compare.
 *
 * The worker protocol is plain postMessage; `installWindtunnelWorker`
 * goes in the worker, `runWindtunnel` on the page. `replayWindtunnel` runs
 * the same engine in-process (tests, Node, a worker-less fallback).
 */

import { canonicalStringify, sha256Hex } from "../../crypto";
import type { GateStatus, PolicyProvider, Receipt } from "../../interfaces";
import { createWasmPolicy, toGateDecision } from "../../policy/wasm";
import { verifyChain } from "../../receipts";
import { defaultReceiptInput } from "./index";

export const WINDTUNNEL_FORMAT = "tarmac.windtunnel/v1";

export type FlipKind = "tightened" | "loosened" | "recoded";

export interface WindtunnelFlip {
	readonly seq: number;
	readonly action: string;
	readonly tool: string | null;
	readonly kind: FlipKind;
	readonly baseline: { readonly status: GateStatus; readonly reasonCode: string };
	readonly candidate: { readonly status: GateStatus; readonly reasonCode: string };
}

export interface WindtunnelReport {
	readonly format: typeof WINDTUNNEL_FORMAT;
	readonly chainOk: boolean;
	readonly chainReason: string | null;
	readonly baselineSha256: string;
	readonly candidateSha256: string;
	readonly replayed: number;
	readonly unchanged: number;
	readonly tightened: number;
	readonly loosened: number;
	readonly recoded: number;
	readonly flips: readonly WindtunnelFlip[];
	/** True when the candidate loosens nothing. */
	readonly safeToStage: boolean;
	/** SHA-256 of the canonical report without this field. */
	readonly reportSha256: string;
}

export type ConnectorTrust = Readonly<Record<string, { readonly kind: string; readonly trust: string }>>;

const RANK: Readonly<Record<GateStatus, number>> = { ALLOW: 0, STEP_UP: 1, DENY: 2 };

function classify(a: GateStatus, b: GateStatus): FlipKind {
	if (a === b) return "recoded";
	return RANK[b] > RANK[a] ? "tightened" : "loosened";
}

function connectorLookup(connectors: ConnectorTrust) {
	return (id: string | null) => (id && connectors[id]) || { kind: "unknown", trust: "untrusted" };
}

/** The replay engine. Pure apart from the hash; same inputs, same report. */
export async function replayWindtunnel(
	receipts: readonly Receipt[],
	baseline: PolicyProvider,
	candidate: PolicyProvider,
	connectors: ConnectorTrust = {},
): Promise<WindtunnelReport> {
	const ordered = [...receipts].sort((x, y) => x.payload.seq - y.payload.seq);
	const chain = await verifyChain(ordered);
	const toInput = defaultReceiptInput(connectorLookup(connectors));
	const flips: WindtunnelFlip[] = [];
	let replayed = 0;
	if (chain.ok) {
		for (const r of ordered) {
			if (r.payload.kind !== "decision") continue;
			replayed++;
			const input = toInput(r);
			const b = toGateDecision(baseline.evaluate(input));
			const c = toGateDecision(candidate.evaluate(input));
			if (b.status === c.status && b.reason_code === c.reason_code) continue;
			flips.push({
				seq: r.payload.seq,
				action: r.payload.action,
				tool: r.payload.tool,
				kind: classify(b.status, c.status),
				baseline: { status: b.status, reasonCode: b.reason_code },
				candidate: { status: c.status, reasonCode: c.reason_code },
			});
		}
	}
	const count = (k: FlipKind) => flips.filter((f) => f.kind === k).length;
	const body = {
		format: WINDTUNNEL_FORMAT,
		chainOk: chain.ok,
		chainReason: chain.ok ? null : (chain.reason ?? "chain_invalid"),
		baselineSha256: baseline.sha256,
		candidateSha256: candidate.sha256,
		replayed,
		unchanged: replayed - flips.length,
		tightened: count("tightened"),
		loosened: count("loosened"),
		recoded: count("recoded"),
		flips,
		safeToStage: chain.ok && count("loosened") === 0,
	} as const;
	return { ...body, reportSha256: await sha256Hex(canonicalStringify(body)) };
}

/** Recomputes reportSha256; true when the report is unaltered. */
export async function verifyWindtunnelReport(report: WindtunnelReport): Promise<boolean> {
	const { reportSha256, ...body } = report;
	return reportSha256 === (await sha256Hex(canonicalStringify(body)));
}

// ------------------------------------------------------------------ worker protocol

export interface WindtunnelPolicyBytes {
	readonly bytes: ArrayBuffer;
	readonly entrypoint: string;
}

export interface WindtunnelRequest {
	readonly type: "tarmac:windtunnel";
	readonly id: string;
	readonly receipts: readonly Receipt[];
	readonly baseline: WindtunnelPolicyBytes;
	readonly candidate: WindtunnelPolicyBytes;
	readonly connectors?: ConnectorTrust;
}

export type WindtunnelResponse =
	| { readonly type: "tarmac:windtunnel-result"; readonly id: string; readonly ok: true; readonly report: WindtunnelReport }
	| { readonly type: "tarmac:windtunnel-result"; readonly id: string; readonly ok: false; readonly error: string };

/** Handles one request; the worker side of the protocol, exposed for tests. */
export async function handleWindtunnelRequest(req: WindtunnelRequest): Promise<WindtunnelResponse> {
	try {
		const [baseline, candidate] = await Promise.all([
			createWasmPolicy(req.baseline.bytes, req.baseline.entrypoint),
			createWasmPolicy(req.candidate.bytes, req.candidate.entrypoint),
		]);
		const report = await replayWindtunnel(req.receipts, baseline, candidate, req.connectors ?? {});
		return { type: "tarmac:windtunnel-result", id: req.id, ok: true, report };
	} catch (error) {
		return { type: "tarmac:windtunnel-result", id: req.id, ok: false, error: error instanceof Error ? error.message : String(error) };
	}
}

export interface WindtunnelPort {
	postMessage(message: unknown): void;
	addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
	removeEventListener?(type: "message", listener: (event: { data: unknown }) => void): void;
}

/** Call once inside a dedicated worker: `installWindtunnelWorker(self)`. */
export function installWindtunnelWorker(scope: WindtunnelPort): void {
	scope.addEventListener("message", (event) => {
		const req = event.data as WindtunnelRequest | null;
		if (!req || req.type !== "tarmac:windtunnel") return;
		void handleWindtunnelRequest(req).then((res) => scope.postMessage(res));
	});
}

let nextId = 0;

/** Page side: send one replay to a Windtunnel worker and await its report. */
export function runWindtunnel(worker: WindtunnelPort, req: Omit<WindtunnelRequest, "type" | "id">): Promise<WindtunnelReport> {
	const id = `wt-${++nextId}`;
	return new Promise((resolve, reject) => {
		const listener = (event: { data: unknown }) => {
			const res = event.data as WindtunnelResponse | null;
			if (!res || res.type !== "tarmac:windtunnel-result" || res.id !== id) return;
			worker.removeEventListener?.("message", listener);
			if (res.ok) resolve(res.report);
			else reject(new Error(`windtunnel: ${res.error}`));
		};
		worker.addEventListener("message", listener);
		worker.postMessage({ type: "tarmac:windtunnel", id, ...req } satisfies WindtunnelRequest);
	});
}
