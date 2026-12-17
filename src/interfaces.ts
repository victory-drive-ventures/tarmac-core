// SPDX-License-Identifier: Apache-2.0
/**
 * The four adapter seams downstream code plugs into.
 *
 *   PolicyProvider   -- anything that turns a policy input into a decision,
 *                       synchronously and offline (compiled Rego Wasm here).
 *   EnclaveHost      -- the main-thread handle on an isolated enclave
 *                       (dedicated worker + sandboxed guest iframe).
 *   ReceiptSink      -- append-only storage for signed, hash-chained receipts.
 *   ConnectorBridge  -- adapts one connector family (MCP tool manifests,
 *                       osquery packs, ...) onto Tarmac's fixed action classes.
 *
 * Layers built on top, such as airlock-protocol, depend on these types only,
 * never on a concrete class.
 */

export type GateStatus = "ALLOW" | "DENY" | "STEP_UP";
export type BlastRadius = "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type PolicyProfile = "baseline" | "strict";
export type Cohort = "standard-chromium" | "island-enterprise";
export const COHORTS: readonly Cohort[] = ["standard-chromium", "island-enterprise"];

export type ConnectorKind = "mcp" | "osquery";
export type ConnectorTrust = "first_party" | "third_party" | "unknown";

/** The fixed action classes tarmac_gate.rego governs. */
export type ActionClass =
	| "mcp:read"
	| "mcp:web_read"
	| "mcp:write"
	| "mcp:egress"
	| "mcp:privileged"
	| "mcp:unmapped"
	| "osquery:select"
	| "osquery:sensitive"
	| "osquery:mutation";

export type TaintTag = "INTERNAL_VERIFIED" | "UNTRUSTED_EXTERNAL";

// ---------------------------------------------------------------- policy

export interface GateDecision {
	readonly allow: boolean;
	readonly status: GateStatus;
	readonly reason_code: string;
	readonly reason: string;
	readonly blast_radius: BlastRadius;
	readonly profile: string;
}

/** A loaded, synchronous policy. `evaluate` returns the entrypoint's raw
 * result, or `undefined` when the policy produced none. */
export interface PolicyProvider<TResult = unknown> {
	readonly entrypoint: string;
	readonly sha256: string;
	evaluate(input: unknown): TResult | undefined;
}

export type PolicyOrigin = "build" | "hmr" | "registry";

export interface PolicySwapRequest {
	readonly bytes: ArrayBuffer;
	/** The digest the caller expects (e.g. a signed registry manifest's policySha256).
	 * The worker recomputes it and refuses the swap on mismatch. */
	readonly expectedSha256: string;
	readonly origin: PolicyOrigin;
	readonly label: string;
}

export interface PolicySwapResult {
	readonly ok: boolean;
	readonly error?: string;
	readonly policy?: ActivePolicy;
}

export interface ActivePolicy {
	readonly sha256: string;
	readonly label: string;
	readonly origin: PolicyOrigin;
	readonly profile: string;
	readonly loadedAt: string;
	/** Mean in-worker evaluation latency of a warm benchmark batch, in microseconds. */
	readonly benchmarkUs: number;
}

/** /policy/index.json, written by the tarmacRego build plugin. */
export interface PolicyIndexEntry {
	readonly name: string;
	readonly entrypoint: string;
	readonly sha256: string;
	readonly file: string;
	readonly bytes: number;
}

export interface PolicyIndex {
	readonly format: "tarmac.policy-index/v1";
	readonly policies: readonly PolicyIndexEntry[];
}

// ---------------------------------------------------------------- connectors

export interface ConnectorRef {
	readonly kind: ConnectorKind;
	readonly id: string;
	readonly trust: ConnectorTrust;
}

/** One governed call: a tool on an MCP server or a query in an osquery pack. */
export interface ConnectorCall {
	readonly connector: ConnectorRef;
	readonly tool: string;
	readonly action: ActionClass;
	readonly manifestValid: boolean;
}

export interface ClassifiedTool {
	readonly tool: string;
	readonly action: ActionClass;
	readonly rule: string;
	readonly rationale: string;
	/** osquery only: the statement and the tables it reads. */
	readonly sql?: string;
	readonly tables?: readonly string[];
}

export interface ValidationIssue {
	readonly path: string;
	readonly message: string;
}

export type ValidationResult<TManifest> =
	| { readonly ok: true; readonly manifest: TManifest; readonly issues: readonly [] }
	| { readonly ok: false; readonly issues: readonly ValidationIssue[] };

export interface ConnectorBridge<TManifest = unknown> {
	readonly kind: ConnectorKind;
	/** Cheap structural sniff: does this JSON look like this family's manifest? */
	detect(raw: unknown): boolean;
	validate(raw: unknown): ValidationResult<TManifest>;
	/** A stable display name / slug for the manifest. */
	name(manifest: TManifest): string;
	classify(manifest: TManifest): readonly ClassifiedTool[];
}

// ---------------------------------------------------------------- receipts

export type ReceiptKind = "decision" | "policy_swap" | "taint_reset";

export interface ReceiptPayload {
	readonly seq: number;
	readonly ts: string;
	readonly kind: ReceiptKind;
	readonly action: string;
	readonly connector: string | null;
	readonly tool: string | null;
	readonly decision: GateStatus;
	readonly reasonCode: string;
	readonly blastRadius: BlastRadius;
	readonly profile: string;
	readonly policySha256: string;
	readonly latencyUs: number;
	readonly taint: readonly TaintTag[];
	readonly detail: string;
}

/** A signed, hash-chained receipt.
 *   receiptHash = SHA-256(canonical({v, payload, prevHash, kid}))
 *   sig         = ES256(receiptHash), base64url, by the key `kid` names. */
export interface Receipt {
	readonly v: 1;
	readonly payload: ReceiptPayload;
	readonly prevHash: string;
	readonly receiptHash: string;
	readonly sig: string;
	readonly kid: string;
	readonly publicKeyJwk: JsonWebKey;
}

export interface LedgerHead {
	readonly seq: number;
	readonly hash: string;
}

export type ReceiptSinkKind = "opfs-sync" | "memory";

export interface ReceiptSink {
	readonly kind: ReceiptSinkKind;
	/** The last committed receipt's seq/hash, or seq -1 + genesis on an empty ledger. */
	head(): LedgerHead;
	/** Appends one receipt. Must refuse anything that does not extend head(). */
	append(receipt: Receipt): void | Promise<void>;
	readAll(): readonly Receipt[] | Promise<readonly Receipt[]>;
	close?(): void;
}

export interface ReceiptBundle {
	readonly format: "tarmac.receipt-bundle/v1";
	readonly exportedAt: string;
	readonly device: { readonly kid: string; readonly cohort: Cohort; readonly sink: ReceiptSinkKind };
	readonly count: number;
	readonly head: string;
	readonly receipts: readonly Receipt[];
}

// ---------------------------------------------------------------- enclave host

export interface IsolationReport {
	readonly crossOriginIsolated: boolean;
	readonly sharedArrayBuffer: boolean;
	readonly opfsSyncAccess: boolean;
	readonly secureContext: boolean;
}

export interface LatencyStats {
	readonly samples: number;
	readonly lastUs: number;
	readonly p50Us: number;
	readonly p99Us: number;
	readonly maxUs: number;
}

export interface EnclaveStatus {
	readonly ready: boolean;
	readonly isolation: IsolationReport;
	readonly sink: ReceiptSinkKind;
	readonly sinkNote: string | null;
	readonly device: { readonly kid: string; readonly publicKeyJwk: JsonWebKey; readonly persisted: boolean };
	readonly policy: ActivePolicy | null;
	readonly head: LedgerHead;
	readonly taint: readonly TaintTag[];
	readonly latency: LatencyStats;
}

export interface GateOutcome {
	readonly decision: GateDecision;
	readonly latencyUs: number;
	/** Present unless the call was a dry run. */
	readonly receipt?: Receipt;
	readonly taint: readonly TaintTag[];
}

export type EnclaveEvent =
	| { readonly type: "receipt"; readonly receipt: Receipt }
	| { readonly type: "status"; readonly status: EnclaveStatus };

export interface EvaluateOptions {
	/** Evaluate only: no receipt, no taint change. Used for gating previews. */
	readonly dryRun?: boolean;
}

export interface EnclaveHost {
	status(): Promise<EnclaveStatus>;
	evaluate(call: ConnectorCall, options?: EvaluateOptions): Promise<GateOutcome>;
	swapPolicy(request: PolicySwapRequest): Promise<PolicySwapResult>;
	resetTaint(): Promise<Receipt>;
	exportReceipts(cohort: Cohort): Promise<ReceiptBundle>;
	subscribe(listener: (event: EnclaveEvent) => void): () => void;
	dispose(): void;
}
