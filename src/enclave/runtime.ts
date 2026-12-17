// SPDX-License-Identifier: Apache-2.0
/**
 * The enclave runtime, independent of where it runs. A dedicated worker
 * (worker-runtime.ts) and the in-process host (in-process.ts) both drive
 * this same code, so the gate, receipts, taint and policy-swap semantics are
 * identical in both. The environment supplies only: event delivery, the
 * isolation report, the device key, and the receipt sink.
 *
 * Owns: the device signing key (non-extractable), the loaded policy (compiled
 * Rego Wasm, swapped atomically), the receipt sink, and the session taint
 * lineage (union-only; cleared only by an explicit, receipted reset).
 */

import type { SigningIdentity } from "../crypto";
import { sha256Hex } from "../crypto";
import type {
	ActivePolicy,
	Cohort,
	ConnectorCall,
	EnclaveEvent,
	EnclaveStatus,
	EvaluateOptions,
	GateDecision,
	GateOutcome,
	IsolationReport,
	PolicyProvider,
	PolicySwapRequest,
	PolicySwapResult,
	Receipt,
	ReceiptBundle,
	ReceiptPayload,
	ReceiptSink,
	TaintTag,
} from "../interfaces";
import { LatencyWindow, benchmarkPolicy, createWasmPolicy, toGateDecision } from "../policy/wasm";
import { sealReceipt } from "../receipts";
import { GATE_ENTRYPOINT, type EnclaveRequest } from "./protocol";

export interface EnclaveEnvironment {
	emit(event: EnclaveEvent): void;
	isolation(): IsolationReport;
	loadKey(): Promise<{ identity: SigningIdentity; persisted: boolean }>;
	openSink(): Promise<{ sink: ReceiptSink; note: string | null }>;
}

/** Any EnclaveRequest without its transport id. */
export type EnclaveOp = EnclaveRequest extends infer R ? (R extends { id: number } ? Omit<R, "id"> : never) : never;

export interface EnclaveRuntime {
	/** Runs one op. Ops are serialized: read-head -> sign -> append never interleaves. */
	handle(op: EnclaveOp): Promise<unknown>;
}

const BENCH_INPUT = {
	action: "mcp:read",
	connector: { kind: "mcp", id: "bench", trust: "first_party" },
	tool: "bench",
	taint_lineage: ["INTERNAL_VERIFIED"],
	manifest_valid: true,
};

export function createEnclaveRuntime(env: EnclaveEnvironment): EnclaveRuntime {
	// ------------------------------------------------------------------ state

	interface State {
		identity: SigningIdentity;
		keyPersisted: boolean;
		sink: ReceiptSink;
		sinkNote: string | null;
		policy: PolicyProvider | null;
		active: ActivePolicy | null;
		taint: Set<TaintTag>;
		latency: LatencyWindow;
	}

		let state: State | null = null;

	function taintList(s: State): TaintTag[] {
		return [...s.taint].sort();
	}

	function status(): EnclaveStatus {
		const s = requireState();
		return {
			ready: true,
			isolation: env.isolation(),
			sink: s.sink.kind,
			sinkNote: s.sinkNote,
			device: { kid: s.identity.kid, publicKeyJwk: s.identity.publicKeyJwk, persisted: s.keyPersisted },
			policy: s.active,
			head: s.sink.head(),
			taint: taintList(s),
			latency: s.latency.stats(),
		};
	}

	function requireState(): State {
		if (!state) throw new Error("enclave not initialized");
		return state;
	}

	// ------------------------------------------------------------------ receipts

	async function seal(fields: Omit<ReceiptPayload, "seq" | "ts" | "taint" | "profile" | "policySha256">): Promise<Receipt> {
		const s = requireState();
		const head = s.sink.head();
		const payload: ReceiptPayload = {
			seq: head.seq + 1,
			ts: new Date().toISOString(),
			taint: taintList(s),
			profile: s.active?.profile ?? "none",
			policySha256: s.active?.sha256 ?? "none",
			...fields,
		};
		const receipt = await sealReceipt(payload, head.hash, s.identity);
		await s.sink.append(receipt);
		env.emit({ type: "receipt", receipt });
		return receipt;
	}

	// ------------------------------------------------------------------ ops

	function failClosed(reasonCode: string, reason: string): GateDecision {
		return { allow: false, status: "DENY", reason_code: reasonCode, reason, blast_radius: "HIGH", profile: requireState().active?.profile ?? "none" };
	}

	async function swapPolicy(request: PolicySwapRequest): Promise<PolicySwapResult> {
		const s = requireState();
		const actual = await sha256Hex(request.bytes);
		if (actual !== request.expectedSha256) {
			return { ok: false, error: `digest mismatch: expected ${request.expectedSha256.slice(0, 12)}…, got ${actual.slice(0, 12)}…` };
		}
		let next: PolicyProvider;
		let profile: string;
		try {
			next = await createWasmPolicy(request.bytes, GATE_ENTRYPOINT);
			const probe = toGateDecision(next.evaluate(BENCH_INPUT));
			if (probe.reason_code === "policy_no_result" || probe.reason_code === "policy_malformed_result") {
				return { ok: false, error: `candidate policy failed its smoke evaluation (${probe.reason_code})` };
			}
			profile = probe.profile;
		} catch (error) {
			return { ok: false, error: `candidate policy failed to load: ${(error as Error).message}` };
		}
		const previous = s.active;
		// Atomic: in-flight evaluations already hold the old provider reference.
		s.policy = next;
		s.active = {
			sha256: actual,
			label: request.label,
			origin: request.origin,
			profile,
			loadedAt: new Date().toISOString(),
			benchmarkUs: benchmarkPolicy(next, BENCH_INPUT),
		};
		await seal({
			kind: "policy_swap",
			action: "enclave:policy_swap",
			connector: null,
			tool: null,
			decision: "ALLOW",
			reasonCode: request.origin === "registry" ? "registry_bundle_verified" : request.origin === "hmr" ? "dev_hot_reload" : "build_policy_loaded",
			blastRadius: "NONE",
			latencyUs: 0,
			detail: `${previous ? previous.sha256.slice(0, 12) : "none"} -> ${actual.slice(0, 12)} (${request.label})`,
		});
		env.emit({ type: "status", status: status() });
		return { ok: true, policy: s.active };
	}

	async function evaluate(call: ConnectorCall, options: EvaluateOptions): Promise<GateOutcome> {
		const s = requireState();
		const input = {
			action: call.action,
			connector: call.connector,
			tool: call.tool,
			taint_lineage: taintList(s),
			manifest_valid: call.manifestValid === true,
		};
		const policy = s.policy;
		const t0 = performance.now();
		let decision: GateDecision;
		if (!policy) {
			decision = failClosed("no_policy_loaded", "No policy is loaded; denied.");
		} else {
			try {
				decision = toGateDecision(policy.evaluate(input));
			} catch (error) {
				decision = failClosed("policy_evaluation_error", `Policy evaluation threw: ${(error as Error).message}`);
			}
		}
		const latencyUs = Math.round((performance.now() - t0) * 10000) / 10;
		if (options.dryRun) return { decision, latencyUs, taint: taintList(s) };

		s.latency.record(latencyUs);
		const receipt = await seal({
			kind: "decision",
			action: call.action,
			connector: `${call.connector.kind}:${call.connector.id}`,
			tool: call.tool,
			decision: decision.status,
			reasonCode: decision.reason_code,
			blastRadius: decision.blast_radius,
			latencyUs,
			detail: decision.reason,
		});
		// Taint grows after the decision it caused is sealed.
		if (decision.allow && call.action === "mcp:web_read") s.taint.add("UNTRUSTED_EXTERNAL");
		env.emit({ type: "status", status: status() });
		return { decision, latencyUs, receipt, taint: taintList(s) };
	}

	async function resetTaint(): Promise<Receipt> {
		const s = requireState();
		const before = taintList(s).join(",");
		s.taint = new Set<TaintTag>(["INTERNAL_VERIFIED"]);
		const receipt = await seal({
			kind: "taint_reset",
			action: "enclave:taint_reset",
			connector: null,
			tool: null,
			decision: "ALLOW",
			reasonCode: "operator_taint_reset",
			blastRadius: "LOW",
			latencyUs: 0,
			detail: `taint ${before} -> INTERNAL_VERIFIED`,
		});
		env.emit({ type: "status", status: status() });
		return receipt;
	}

	async function exportBundle(cohort: Cohort): Promise<ReceiptBundle> {
		const s = requireState();
		const receipts = await s.sink.readAll();
		return {
			format: "tarmac.receipt-bundle/v1",
			exportedAt: new Date().toISOString(),
			device: { kid: s.identity.kid, cohort, sink: s.sink.kind },
			count: receipts.length,
			head: s.sink.head().hash,
			receipts,
		};
	}

	async function init(policy: PolicySwapRequest | null): Promise<EnclaveStatus> {
		if (!state) {
			const [{ identity, persisted }, { sink, note }] = await Promise.all([env.loadKey(), env.openSink()]);
			state = {
				identity,
				keyPersisted: persisted,
				sink,
				sinkNote: note,
				policy: null,
				active: null,
				taint: new Set<TaintTag>(["INTERNAL_VERIFIED"]),
				latency: new LatencyWindow(),
			};
		}
		if (policy) {
			const result = await swapPolicy(policy);
			if (!result.ok) throw new Error(result.error);
		}
		return status();
	}


	function dispatch(req: EnclaveOp): Promise<unknown> {
		switch (req.op) {
			case "init":
				return init(req.policy);
			case "status":
				return Promise.resolve(status());
			case "evaluate":
				return evaluate(req.call, req.options);
			case "swapPolicy":
				return swapPolicy(req.request);
			case "resetTaint":
				return resetTaint();
			case "export":
				return exportBundle(req.cohort);
		}
	}

	let tail: Promise<unknown> = Promise.resolve();
	return {
		handle(op) {
			const run = tail.then(() => dispatch(op));
			tail = run.catch(() => undefined);
			return run;
		},
	};
}