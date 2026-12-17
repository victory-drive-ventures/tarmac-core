// SPDX-License-Identifier: Apache-2.0
import type {
	Cohort,
	ConnectorCall,
	EnclaveEvent,
	EnclaveStatus,
	EvaluateOptions,
	GateOutcome,
	PolicySwapRequest,
	PolicySwapResult,
	Receipt,
	ReceiptBundle,
} from "../interfaces";

/** Main thread -> worker. Every request is answered exactly once. */
export type EnclaveRequest =
	| { readonly id: number; readonly op: "init"; readonly policy: PolicySwapRequest | null }
	| { readonly id: number; readonly op: "status" }
	| { readonly id: number; readonly op: "evaluate"; readonly call: ConnectorCall; readonly options: EvaluateOptions }
	| { readonly id: number; readonly op: "swapPolicy"; readonly request: PolicySwapRequest }
	| { readonly id: number; readonly op: "resetTaint" }
	| { readonly id: number; readonly op: "export"; readonly cohort: Cohort };

export interface EnclaveResultMap {
	init: EnclaveStatus;
	status: EnclaveStatus;
	evaluate: GateOutcome;
	swapPolicy: PolicySwapResult;
	resetTaint: Receipt;
	export: ReceiptBundle;
}

export type EnclaveResponse =
	| { readonly id: number; readonly ok: true; readonly result: unknown }
	| { readonly id: number; readonly ok: false; readonly error: string };

export interface EnclaveEventMessage {
	readonly event: EnclaveEvent;
}

export const GATE_ENTRYPOINT = "tarmac/gate/decision";
