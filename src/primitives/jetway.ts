// SPDX-License-Identifier: Apache-2.0
/**
 * Jetway: schema-validated, bidirectional tool-invocation frames.
 *
 * A Jetway is the only sanctioned path from an agent to a tool (an MCP
 * `tools/call` or any host API). Each direction carries one frame shape:
 *
 *   jetway.request   { v, kind, id, tool, action, args }
 *   jetway.response  { v, kind, id, ok, result | error }
 *
 * Frames are validated strictly (exact key set, bounded size and depth;
 * descriptions are never consulted). A request executes only through
 * `jetwayExecute`, which demands a `JetwayAdmission` that `admitJetway`
 * minted after (1) the frame validated, (2) a Visa was presented together
 * with a DPoP proof bound to its key, (3) the Visa's scope covers the tool
 * or its action class, and (4) Reef evaluated the payload's taint lineage.
 * Admissions are unforgeable (held in a module-private WeakMap), bound to
 * one frame id, and single-use.
 *
 * When a compiled admission policy (policies/primitives, entrypoint
 * tarmac/primitives/jetway/decision) is supplied it must also ALLOW: the
 * built-in checks and the policy are combined restrict-only.
 */

import { canonicalStringify } from "../crypto";
import type { ActionClass, GateDecision, PolicyProvider, ValidationIssue, ValidationResult } from "../interfaces";
import { toGateDecision } from "../policy/wasm";
import { evaluateReef, type ReefEvaluation, type ReefStamp } from "./reef";
import { presentVisa, visaCovers, type PresentVisaOptions, type VisaClaims } from "./visa";

export const JETWAY_ENTRYPOINT = "tarmac/primitives/jetway/decision";
export const MAX_FRAME_BYTES = 64 * 1024;
export const MAX_FRAME_DEPTH = 16;

const ACTIONS: ReadonlySet<ActionClass> = new Set<ActionClass>([
	"mcp:read",
	"mcp:web_read",
	"mcp:write",
	"mcp:egress",
	"mcp:privileged",
	"mcp:unmapped",
	"osquery:select",
	"osquery:sensitive",
	"osquery:mutation",
]);

/** Actions an untrusted/external lineage may never reach. */
export const REEF_GUARDED_SINKS: ReadonlySet<ActionClass> = new Set<ActionClass>([
	"mcp:write",
	"mcp:egress",
	"mcp:privileged",
	"osquery:mutation",
]);

export interface JetwayRequestFrame {
	readonly v: 1;
	readonly kind: "jetway.request";
	readonly id: string;
	readonly tool: string;
	readonly action: ActionClass;
	readonly args: Readonly<Record<string, unknown>>;
}

export interface JetwayResponseFrame {
	readonly v: 1;
	readonly kind: "jetway.response";
	readonly id: string;
	readonly ok: boolean;
	readonly result?: unknown;
	readonly error?: { readonly code: string; readonly message: string };
}

export type JetwayFrame = JetwayRequestFrame | JetwayResponseFrame;

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const TOOL_RE = /^[A-Za-z0-9_.:/-]{1,128}$/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
	return v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function depthOf(v: unknown, depth = 0): number {
	if (depth > MAX_FRAME_DEPTH) return depth;
	if (Array.isArray(v)) return Math.max(depth, ...v.map((x) => depthOf(x, depth + 1)));
	if (v !== null && typeof v === "object") return Math.max(depth, ...Object.values(v).map((x) => depthOf(x, depth + 1)));
	return depth;
}

function exactKeys(o: Record<string, unknown>, required: readonly string[], optional: readonly string[], issues: ValidationIssue[]): void {
	for (const k of required) if (!(k in o)) issues.push({ path: `$.${k}`, message: "required" });
	for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) issues.push({ path: `$.${k}`, message: "unknown field" });
}

export function validateJetwayFrame(raw: unknown): ValidationResult<JetwayFrame> {
	const issues: ValidationIssue[] = [];
	if (!isPlainObject(raw)) return { ok: false, issues: [{ path: "$", message: "frame must be a JSON object" }] };
	let size: number;
	try {
		size = new TextEncoder().encode(JSON.stringify(raw)).byteLength;
	} catch {
		return { ok: false, issues: [{ path: "$", message: "frame is not JSON-serializable" }] };
	}
	if (size > MAX_FRAME_BYTES) issues.push({ path: "$", message: `frame exceeds ${MAX_FRAME_BYTES} bytes` });
	if (depthOf(raw) > MAX_FRAME_DEPTH) issues.push({ path: "$", message: `frame nests deeper than ${MAX_FRAME_DEPTH}` });
	if (raw.v !== 1) issues.push({ path: "$.v", message: "must be 1" });
	if (typeof raw.id !== "string" || !ID_RE.test(raw.id)) issues.push({ path: "$.id", message: "must match [A-Za-z0-9_-]{8,64}" });
	if (raw.kind === "jetway.request") {
		exactKeys(raw, ["v", "kind", "id", "tool", "action", "args"], [], issues);
		if (typeof raw.tool !== "string" || !TOOL_RE.test(raw.tool)) issues.push({ path: "$.tool", message: "invalid tool name" });
		if (!ACTIONS.has(raw.action as ActionClass)) issues.push({ path: "$.action", message: "unknown action class" });
		if (!isPlainObject(raw.args)) issues.push({ path: "$.args", message: "must be a JSON object" });
	} else if (raw.kind === "jetway.response") {
		exactKeys(raw, ["v", "kind", "id", "ok"], ["result", "error"], issues);
		if (typeof raw.ok !== "boolean") issues.push({ path: "$.ok", message: "must be a boolean" });
		if (raw.ok === true && "error" in raw) issues.push({ path: "$.error", message: "an ok response carries no error" });
		if (raw.ok === false) {
			const e = raw.error;
			if (!isPlainObject(e) || typeof e.code !== "string" || typeof e.message !== "string") {
				issues.push({ path: "$.error", message: "a failed response needs {code, message}" });
			}
			if ("result" in raw) issues.push({ path: "$.result", message: "a failed response carries no result" });
		}
	} else {
		issues.push({ path: "$.kind", message: "must be jetway.request or jetway.response" });
	}
	return issues.length === 0 ? { ok: true, manifest: raw as unknown as JetwayFrame, issues: [] } : { ok: false, issues };
}

// ------------------------------------------------------------------ admission

/** The admission policy's input (policies/primitives/jetway_admission.rego). */
export interface JetwayPolicyInput {
	readonly frame_valid: boolean;
	readonly tool: string | null;
	readonly action: string | null;
	readonly visa: { readonly bound: boolean; readonly covers: boolean; readonly code: string };
	readonly reef: { readonly evaluated: boolean; readonly origin: string; readonly verified: boolean };
}

/** Opaque proof that a frame passed admission. Only admitJetway can mint one. */
export interface JetwayAdmission {
	readonly frameId: string;
	readonly decision: GateDecision;
	readonly visa: VisaClaims;
	readonly reef: ReefEvaluation;
}

const minted = new WeakMap<JetwayAdmission, { consumed: boolean; readonly canonical: string }>();

export type AdmissionResult =
	| { readonly admitted: true; readonly admission: JetwayAdmission; readonly input: JetwayPolicyInput }
	| { readonly admitted: false; readonly decision: GateDecision; readonly input: JetwayPolicyInput };

export interface AdmitRequest {
	readonly frame: unknown;
	/** Compact-JWS Visa token. */
	readonly visa: string;
	/** DPoP proof bound to the Visa's cnf.jkt. */
	readonly dpop: string;
	/** Reef stamps for the payload this call carries (its own stamp + ancestors). */
	readonly reef: readonly ReefStamp[];
}

export interface AdmitOptions {
	readonly visa: PresentVisaOptions;
	readonly reefTrustedKids: ReadonlySet<string>;
	/** Compiled admission policy; when present it must ALLOW too. */
	readonly policy?: PolicyProvider;
}

const decision = (allow: boolean, code: string, reason: string, radius: GateDecision["blast_radius"]): GateDecision => ({
	allow,
	status: allow ? "ALLOW" : "DENY",
	reason_code: code,
	reason,
	blast_radius: radius,
	profile: "jetway",
});

/** Built-in admission rules. policies/primitives/jetway_admission.rego states the same rules; the hangar parity test pins them together. */
export function decideJetway(input: JetwayPolicyInput): GateDecision {
	if (!input.frame_valid) return decision(false, "jetway_frame_invalid", "Jetway frame failed schema validation.", "HIGH");
	if (!input.visa.bound) return decision(false, "visa_not_bound", `No Visa bound by a DPoP proof (${input.visa.code}).`, "HIGH");
	if (!input.visa.covers) return decision(false, "visa_scope_missing", "The Visa's scope does not cover this tool or action.", "HIGH");
	if (!input.reef.evaluated) return decision(false, "reef_not_evaluated", "Reef taint evaluation did not run.", "HIGH");
	if (input.action === "mcp:unmapped") return decision(false, "unmapped_action", "Unmapped tools never run through a Jetway.", "HIGH");
	if (input.reef.origin !== "trusted/internal" && REEF_GUARDED_SINKS.has(input.action as ActionClass)) {
		return decision(false, "reef_untrusted_blocks_sink", "Untrusted/external lineage cannot reach a write, egress or privileged sink.", "CRITICAL");
	}
	const radius = REEF_GUARDED_SINKS.has(input.action as ActionClass) ? "MEDIUM" : "LOW";
	return decision(true, "jetway_admitted", "Frame valid, Visa bound by DPoP and in scope, Reef evaluated.", radius);
}

export async function admitJetway(request: AdmitRequest, options: AdmitOptions): Promise<AdmissionResult> {
	const validation = validateJetwayFrame(request.frame);
	const frame = validation.ok && validation.manifest.kind === "jetway.request" ? validation.manifest : null;
	const bound = await presentVisa(request.visa, request.dpop, options.visa);
	const reef = await evaluateReef(request.reef, { trustedKids: options.reefTrustedKids });
	const input: JetwayPolicyInput = {
		frame_valid: frame !== null,
		tool: frame?.tool ?? null,
		action: frame?.action ?? null,
		visa: {
			bound: bound.ok,
			covers: bound.ok && frame !== null && visaCovers(bound.visa, frame.tool, frame.action),
			code: bound.ok ? "visa_bound" : bound.code,
		},
		reef: { evaluated: true, origin: reef.origin, verified: reef.verified },
	};
	let verdict = decideJetway(input);
	if (verdict.allow && options.policy) {
		const fromPolicy = toGateDecision(options.policy.evaluate(input));
		if (!fromPolicy.allow) verdict = fromPolicy;
	}
	if (!verdict.allow || !frame || !bound.ok) return { admitted: false, decision: verdict, input };
	const admission: JetwayAdmission = Object.freeze({ frameId: frame.id, decision: verdict, visa: bound.visa, reef });
	minted.set(admission, { consumed: false, canonical: canonicalStringify(frame) });
	return { admitted: true, admission, input };
}

export type JetwayHandler = (frame: JetwayRequestFrame) => Promise<unknown> | unknown;

/**
 * Runs `handler` for an admitted frame and returns a validated response
 * frame. Throws (never runs the handler) on a forged, mismatched or
 * already-used admission.
 */
export async function jetwayExecute(frame: JetwayRequestFrame, admission: JetwayAdmission, handler: JetwayHandler): Promise<JetwayResponseFrame> {
	const state = minted.get(admission);
	if (!state) throw new Error("jetway: admission was not minted by admitJetway");
	if (state.consumed) throw new Error("jetway: admission already used");
	if (admission.frameId !== frame.id) throw new Error("jetway: admission is bound to a different frame");
	if (canonicalStringify(frame) !== state.canonical) throw new Error("jetway: frame changed after admission");
	state.consumed = true;
	let response: JetwayResponseFrame;
	try {
		response = { v: 1, kind: "jetway.response", id: frame.id, ok: true, result: await handler(frame) };
	} catch (error) {
		response = { v: 1, kind: "jetway.response", id: frame.id, ok: false, error: { code: "tool_error", message: error instanceof Error ? error.message : String(error) } };
	}
	const checked = validateJetwayFrame(response.ok && response.result === undefined ? { ...response, result: null } : response);
	if (!checked.ok) {
		return { v: 1, kind: "jetway.response", id: frame.id, ok: false, error: { code: "response_invalid", message: checked.issues.map((i) => `${i.path}: ${i.message}`).join("; ") } };
	}
	return checked.manifest as JetwayResponseFrame;
}

/** The generic middleware seam a host plugs Jetway into. */
export interface JetwayMiddleware {
	admit(request: AdmitRequest): Promise<AdmissionResult>;
	execute(frame: JetwayRequestFrame, admission: JetwayAdmission, handler: JetwayHandler): Promise<JetwayResponseFrame>;
}

export function createJetwayMiddleware(options: AdmitOptions): JetwayMiddleware {
	return { admit: (request) => admitJetway(request, options), execute: jetwayExecute };
}
