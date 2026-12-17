// SPDX-License-Identifier: Apache-2.0
/**
 * Main-thread EnclaveHost backed by a dedicated worker running
 * worker-runtime.ts. The host never sees the signing key, the ledger
 * handle, or the policy instance -- only request/response messages.
 */

import type {
	Cohort,
	ConnectorCall,
	EnclaveEvent,
	EnclaveHost,
	EnclaveStatus,
	EvaluateOptions,
	GateOutcome,
	PolicySwapRequest,
	PolicySwapResult,
	Receipt,
	ReceiptBundle,
} from "../interfaces";
import type { EnclaveEventMessage, EnclaveRequest, EnclaveResponse, EnclaveResultMap } from "./protocol";

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type RequestBody = DistributiveOmit<EnclaveRequest, "id">;

export class WorkerEnclaveHost implements EnclaveHost {
	private nextId = 1;
	private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
	private readonly listeners = new Set<(event: EnclaveEvent) => void>();
	private disposed = false;

	private readonly worker: Worker;

	private constructor(worker: Worker) {
		this.worker = worker;
		worker.addEventListener("message", (event: MessageEvent<EnclaveResponse | EnclaveEventMessage>) => {
			const msg = event.data;
			if ("event" in msg) {
				for (const l of this.listeners) l(msg.event);
				return;
			}
			const entry = this.pending.get(msg.id);
			if (!entry) return;
			this.pending.delete(msg.id);
			if (msg.ok) entry.resolve(msg.result);
			else entry.reject(new Error(msg.error));
		});
		worker.addEventListener("error", (event) => {
			const error = new Error(`enclave worker error: ${event.message}`);
			for (const p of this.pending.values()) p.reject(error);
			this.pending.clear();
		});
	}

	/** Starts the enclave. `initialPolicy` may be null (every call then fails closed). */
	static async start(worker: Worker, initialPolicy: PolicySwapRequest | null): Promise<{ host: WorkerEnclaveHost; status: EnclaveStatus }> {
		const host = new WorkerEnclaveHost(worker);
		const status = await host.call<"init">({ op: "init", policy: initialPolicy });
		return { host, status };
	}

	private call<K extends keyof EnclaveResultMap>(body: RequestBody & { op: K }): Promise<EnclaveResultMap[K]> {
		if (this.disposed) return Promise.reject(new Error("enclave host disposed"));
		const id = this.nextId++;
		return new Promise<EnclaveResultMap[K]>((resolve, reject) => {
			this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
			this.worker.postMessage({ ...body, id });
		});
	}

	status(): Promise<EnclaveStatus> {
		return this.call({ op: "status" });
	}

	evaluate(call: ConnectorCall, options: EvaluateOptions = {}): Promise<GateOutcome> {
		return this.call({ op: "evaluate", call, options });
	}

	swapPolicy(request: PolicySwapRequest): Promise<PolicySwapResult> {
		return this.call({ op: "swapPolicy", request });
	}

	resetTaint(): Promise<Receipt> {
		return this.call({ op: "resetTaint" });
	}

	exportReceipts(cohort: Cohort): Promise<ReceiptBundle> {
		return this.call({ op: "export", cohort });
	}

	subscribe(listener: (event: EnclaveEvent) => void): () => void {
		this.listeners.add(listener);
		return () => this.listeners.delete(listener);
	}

	dispose(): void {
		this.disposed = true;
		this.worker.terminate();
		for (const p of this.pending.values()) p.reject(new Error("enclave host disposed"));
		this.pending.clear();
		this.listeners.clear();
	}
}
