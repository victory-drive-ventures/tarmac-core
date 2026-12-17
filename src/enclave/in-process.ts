// SPDX-License-Identifier: Apache-2.0
/**
 * EnclaveHost without a worker: the same createEnclaveRuntime code the
 * dedicated worker runs, driven in the caller's own context.
 *
 * For tests, server-side rendering, and hosts that cannot spawn workers. It
 * is NOT isolation: key, policy and ledger share the caller's realm, and its
 * isolation report says so (crossOriginIsolated reflects the caller; the
 * sink defaults to memory). Browser apps should prefer WorkerEnclaveHost.
 */

import { createSigningIdentity, type SigningIdentity } from "../crypto";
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
	ReceiptSink,
} from "../interfaces";
import { MemoryReceiptSink } from "../ledger/memory";
import { createEnclaveRuntime } from "./runtime";

export interface InProcessOptions {
	/** Defaults to a fresh non-extractable identity (not persisted). */
	readonly identity?: SigningIdentity;
	/** Defaults to an in-memory sink. */
	readonly sink?: ReceiptSink;
}

export class InProcessEnclaveHost implements EnclaveHost {
	private readonly listeners = new Set<(event: EnclaveEvent) => void>();
	private readonly runtime: ReturnType<typeof createEnclaveRuntime>;
	private disposed = false;

	private constructor(options: InProcessOptions) {
		this.runtime = createEnclaveRuntime({
			emit: (event) => {
				for (const l of this.listeners) l(event);
			},
			isolation: () => ({
				crossOriginIsolated: (globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated === true,
				sharedArrayBuffer: typeof SharedArrayBuffer === "function",
				opfsSyncAccess: false,
				secureContext: (globalThis as { isSecureContext?: boolean }).isSecureContext === true,
			}),
			loadKey: async () => ({ identity: options.identity ?? (await createSigningIdentity()), persisted: false }),
			openSink: async () => ({ sink: options.sink ?? new MemoryReceiptSink(), note: options.sink ? null : "in-process enclave: receipts held in memory" }),
		});
	}

	static async start(initialPolicy: PolicySwapRequest | null, options: InProcessOptions = {}): Promise<{ host: InProcessEnclaveHost; status: EnclaveStatus }> {
		const host = new InProcessEnclaveHost(options);
		const status = (await host.runtime.handle({ op: "init", policy: initialPolicy })) as EnclaveStatus;
		return { host, status };
	}

	private run<T>(op: Parameters<typeof this.runtime.handle>[0]): Promise<T> {
		if (this.disposed) return Promise.reject(new Error("enclave disposed"));
		return this.runtime.handle(op) as Promise<T>;
	}

	status(): Promise<EnclaveStatus> {
		return this.run({ op: "status" });
	}
	evaluate(call: ConnectorCall, options: EvaluateOptions = {}): Promise<GateOutcome> {
		return this.run({ op: "evaluate", call, options });
	}
	swapPolicy(request: PolicySwapRequest): Promise<PolicySwapResult> {
		return this.run({ op: "swapPolicy", request });
	}
	resetTaint(): Promise<Receipt> {
		return this.run({ op: "resetTaint" });
	}
	exportReceipts(cohort: Cohort): Promise<ReceiptBundle> {
		return this.run({ op: "export", cohort });
	}
	subscribe(listener: (event: EnclaveEvent) => void): () => void {
		this.listeners.add(listener);
		return () => this.listeners.delete(listener);
	}
	dispose(): void {
		this.disposed = true;
		this.listeners.clear();
	}
}
