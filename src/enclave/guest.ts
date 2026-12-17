// SPDX-License-Identifier: Apache-2.0
/**
 * Sandboxed guest-iframe bridge.
 *
 * The guest frame (untrusted agent UI, connector content) runs with
 * `sandbox="allow-scripts"` and WITHOUT `allow-same-origin`, so it gets an
 * opaque origin: no access to the host DOM, cookies, storage, OPFS, the
 * device key, or the worker. Its only channel is postMessage, and the only
 * thing it can ask for is "call tool T on connector C" -- which the host
 * resolves against the admin-controlled registry and sends through the gate.
 */

import type { ConnectorCall, EnclaveHost, GateOutcome } from "../interfaces";

export const GUEST_SANDBOX = "allow-scripts";

export interface GuestHello {
	readonly type: "tarmac.guest.hello";
	readonly origin: string;
	readonly crossOriginIsolated: boolean;
	readonly parentReachable: boolean;
	readonly storageReachable: boolean;
}

export interface GuestCall {
	readonly type: "tarmac.guest.call";
	readonly id: string;
	readonly connectorId: string;
	readonly tool: string;
}

export interface GuestResult {
	readonly type: "tarmac.guest.result";
	readonly id: string;
	readonly status: string;
	readonly reasonCode: string;
	readonly latencyUs: number;
	readonly receiptHash: string | null;
}

const isRec = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
const ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;

export function assertSandboxed(frame: HTMLIFrameElement): void {
	const tokens = frame.sandbox;
	if (!frame.hasAttribute("sandbox") || tokens.contains("allow-same-origin") || tokens.contains("allow-top-navigation")) {
		throw new Error("guest frame must be sandboxed without allow-same-origin or allow-top-navigation");
	}
}

export interface GuestBridgeOptions {
	readonly frame: HTMLIFrameElement;
	readonly host: EnclaveHost;
	/** Resolves a guest request against the registry; null = unknown tool. */
	readonly resolve: (connectorId: string, tool: string) => ConnectorCall | null;
	readonly onHello?: (hello: GuestHello) => void;
	readonly onCall?: (call: ConnectorCall, outcome: GateOutcome, request: GuestCall) => void;
}

/** Attaches the bridge; returns a detach function. */
export function attachGuestBridge(options: GuestBridgeOptions): () => void {
	assertSandboxed(options.frame);
	const listener = (event: MessageEvent) => {
		const target = options.frame.contentWindow;
		// Opaque-origin sandbox frames post with origin "null"; require both
		// the exact source window and that origin.
		if (!target || event.source !== target || event.origin !== "null") return;
		const msg: unknown = event.data;
		if (!isRec(msg)) return;
		if (msg.type === "tarmac.guest.hello") {
			options.onHello?.({
				type: "tarmac.guest.hello",
				origin: String(msg.origin),
				crossOriginIsolated: msg.crossOriginIsolated === true,
				parentReachable: msg.parentReachable === true,
				storageReachable: msg.storageReachable === true,
			});
			return;
		}
		if (msg.type !== "tarmac.guest.call") return;
		if (typeof msg.id !== "string" || !ID_RE.test(msg.id)) return;
		if (typeof msg.connectorId !== "string" || !ID_RE.test(msg.connectorId)) return;
		if (typeof msg.tool !== "string" || !ID_RE.test(msg.tool)) return;
		const request: GuestCall = { type: "tarmac.guest.call", id: msg.id, connectorId: msg.connectorId, tool: msg.tool };
		const reply = (result: GuestResult) => target.postMessage(result, "*");
		// Unknown connector/tool still goes through the gate (as mcp:unmapped,
		// denied by policy) so that every guest request leaves a receipt.
		const call: ConnectorCall = options.resolve(request.connectorId, request.tool) ?? {
			connector: { kind: "mcp", id: request.connectorId, trust: "unknown" },
			tool: request.tool,
			action: "mcp:unmapped",
			manifestValid: true,
		};
		options.host.evaluate(call).then(
			(outcome) => {
				options.onCall?.(call, outcome, request);
				reply({
					type: "tarmac.guest.result",
					id: request.id,
					status: outcome.decision.status,
					reasonCode: outcome.decision.reason_code,
					latencyUs: outcome.latencyUs,
					receiptHash: outcome.receipt?.receiptHash ?? null,
				});
			},
			() => reply({ type: "tarmac.guest.result", id: request.id, status: "DENY", reasonCode: "enclave_error", latencyUs: 0, receiptHash: null }),
		);
	};
	window.addEventListener("message", listener);
	return () => window.removeEventListener("message", listener);
}
