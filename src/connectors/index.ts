// SPDX-License-Identifier: Apache-2.0
import { canonicalStringify, sha256Hex } from "../crypto";
import type {
	ClassifiedTool,
	ConnectorBridge,
	ConnectorCall,
	ConnectorKind,
	ConnectorTrust,
	ValidationIssue,
} from "../interfaces";
import { MAX_MANIFEST_BYTES, mcpBridge } from "./mcp";
import { osqueryBridge } from "./osquery";

export { mcpBridge, classifyMcpTool, slugify, MAX_MANIFEST_BYTES, type McpManifest, type McpTool } from "./mcp";
export {
	osqueryBridge,
	classifyOsquerySql,
	SENSITIVE_TABLES,
	SIDE_EFFECT_TABLES,
	type OsqueryPack,
	type OsqueryQuery,
} from "./osquery";

export const BRIDGES: readonly ConnectorBridge[] = [mcpBridge as ConnectorBridge, osqueryBridge as ConnectorBridge];

export type UploadResult =
	| {
			readonly ok: true;
			readonly kind: ConnectorKind;
			readonly name: string;
			readonly manifestSha256: string;
			readonly tools: readonly ClassifiedTool[];
	  }
	| { readonly ok: false; readonly kind: ConnectorKind | null; readonly issues: readonly ValidationIssue[] };

/** Parses, sniffs, validates, and classifies an uploaded manifest. */
export async function parseConnectorUpload(text: string): Promise<UploadResult> {
	const bytes = new TextEncoder().encode(text).byteLength;
	if (bytes > MAX_MANIFEST_BYTES) {
		return { ok: false, kind: null, issues: [{ path: "$", message: `manifest exceeds ${MAX_MANIFEST_BYTES / 1024} KiB` }] };
	}
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch (error) {
		return { ok: false, kind: null, issues: [{ path: "$", message: `not valid JSON: ${(error as Error).message}` }] };
	}
	const bridge = BRIDGES.find((b) => b.detect(raw));
	if (!bridge) {
		return {
			ok: false,
			kind: null,
			issues: [{ path: "$", message: "unrecognized manifest: expected an MCP tools manifest ({name, tools}) or an osquery pack ({queries})" }],
		};
	}
	const result = bridge.validate(raw);
	if (!result.ok) return { ok: false, kind: bridge.kind, issues: result.issues };
	return {
		ok: true,
		kind: bridge.kind,
		name: bridge.name(result.manifest),
		manifestSha256: await sha256Hex(canonicalStringify(result.manifest)),
		tools: bridge.classify(result.manifest),
	};
}

/** A connector as the registry holds it. Trust and per-tool blocks are
 * admin-set; an admin can only tighten what classification produced. */
export interface ConnectorRecord {
	readonly id: string;
	readonly kind: ConnectorKind;
	readonly name: string;
	readonly trust: ConnectorTrust;
	readonly enabled: boolean;
	readonly manifestSha256: string;
	readonly tools: readonly ClassifiedTool[];
	readonly blocked: readonly string[];
	readonly addedAt: string;
}

/** Builds the governed call for one tool of a registered connector. A
 * disabled connector or a blocked tool still reaches the gate -- as
 * mcp:unmapped, which the policy denies and the ledger receipts. */
export function callFor(record: ConnectorRecord, toolName: string): ConnectorCall {
	const tool = record.tools.find((t) => t.tool === toolName);
	const blocked = !record.enabled || record.blocked.includes(toolName) || !tool;
	return {
		connector: { kind: record.kind, id: record.id, trust: record.trust },
		tool: toolName,
		action: blocked ? "mcp:unmapped" : tool.action,
		manifestValid: true,
	};
}
