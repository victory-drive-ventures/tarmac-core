// SPDX-License-Identifier: Apache-2.0
/**
 * osquery query-pack bridge.
 *
 * Accepts the standard pack format `{ "queries": { "<name>": { "query":
 * "SELECT ...", "interval": 3600, ... } } }` (optionally with a top-level
 * `name`). Each query is classified onto:
 *   osquery:select     read-only SELECT over ordinary tables
 *   osquery:sensitive  reads a table that can hold secrets or credentials
 *   osquery:mutation   anything that is not one read-only statement, or a
 *                      side-effecting table (curl makes network requests,
 *                      carves copies files off the host)
 * Classification is lexical and conservative: anything it cannot prove is a
 * single read-only SELECT lands in osquery:mutation, which the gate denies.
 */

import type { ClassifiedTool, ConnectorBridge, ValidationIssue, ValidationResult } from "../interfaces";
import { slugify } from "./mcp";

export const MAX_QUERIES = 200;
export const MAX_QUERY_CHARS = 4096;
const QUERY_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;

export const SENSITIVE_TABLES: ReadonlySet<string> = new Set([
	"shell_history",
	"process_envs",
	"keychain_items",
	"keychain_acls",
	"user_ssh_keys",
	"authorized_keys",
	"shadow",
	"sudoers",
	"chrome_extension_content_scripts",
	"browser_plugins",
	"windows_security_products",
]);

export const SIDE_EFFECT_TABLES: ReadonlySet<string> = new Set(["curl", "curl_certificate", "carves", "yara"]);

export interface OsqueryQuery {
	readonly name: string;
	readonly query: string;
	readonly interval?: number;
	readonly platform?: string;
}

export interface OsqueryPack {
	readonly name: string;
	readonly queries: readonly OsqueryQuery[];
}

const isRec = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Strips comments and string literals so keywords inside them don't count. */
function lexicalSkeleton(sql: string): string {
	return sql
		.replace(/--[^\n]*/g, " ")
		.replace(/\/\*[\s\S]*?\*\//g, " ")
		.replace(/'(?:[^']|'')*'/g, "''")
		.replace(/"(?:[^"]|"")*"/g, '""');
}

const MUTATING = /\b(insert|update|delete|replace|drop|create|alter|attach|detach|pragma|vacuum|reindex)\b/i;

export function classifyOsquerySql(sql: string): Omit<ClassifiedTool, "tool"> {
	const skeleton = lexicalSkeleton(sql).trim().replace(/;\s*$/, "");
	const tables = [...new Set([...skeleton.matchAll(/\b(?:from|join)\s+([A-Za-z_][A-Za-z0-9_]*)/gi)].map((m) => m[1]!.toLowerCase()))];
	const base = { sql, tables };
	if (skeleton.includes(";")) {
		return { ...base, action: "osquery:mutation", rule: "multi-statement", rationale: "More than one statement: refused." };
	}
	if (!/^(select|with)\b/i.test(skeleton) || MUTATING.test(skeleton)) {
		return { ...base, action: "osquery:mutation", rule: "not-read-only", rationale: "Not a single read-only SELECT: refused." };
	}
	const sideEffect = tables.find((t) => SIDE_EFFECT_TABLES.has(t));
	if (sideEffect) {
		return { ...base, action: "osquery:mutation", rule: "side-effect-table", rationale: `"${sideEffect}" has side effects on read (network or file copy): refused.` };
	}
	const sensitive = tables.filter((t) => SENSITIVE_TABLES.has(t));
	if (sensitive.length > 0) {
		return { ...base, action: "osquery:sensitive", rule: "sensitive-table", rationale: `Reads ${sensitive.join(", ")}: may contain secrets.` };
	}
	if (tables.length === 0) {
		return { ...base, action: "osquery:select", rule: "select-constant", rationale: "Read-only SELECT with no table." };
	}
	return { ...base, action: "osquery:select", rule: "select", rationale: "Read-only SELECT." };
}

export const osqueryBridge: ConnectorBridge<OsqueryPack> = {
	kind: "osquery",

	detect(raw) {
		return isRec(raw) && isRec(raw.queries);
	},

	validate(raw): ValidationResult<OsqueryPack> {
		const issues: ValidationIssue[] = [];
		if (!isRec(raw)) return { ok: false, issues: [{ path: "$", message: "pack must be a JSON object" }] };
		if (!isRec(raw.queries)) return { ok: false, issues: [{ path: "$.queries", message: "queries must be an object keyed by query name" }] };
		const name = typeof raw.name === "string" && raw.name.trim() ? raw.name : "osquery-pack";
		const entries = Object.entries(raw.queries);
		if (entries.length === 0) issues.push({ path: "$.queries", message: "at least one query is required" });
		if (entries.length > MAX_QUERIES) issues.push({ path: "$.queries", message: `at most ${MAX_QUERIES} queries` });
		const queries: OsqueryQuery[] = [];
		for (const [qName, q] of entries) {
			const p = `$.queries.${qName}`;
			if (!QUERY_NAME_RE.test(qName)) issues.push({ path: p, message: "query name must match [A-Za-z0-9_.-]{1,128}" });
			if (!isRec(q)) {
				issues.push({ path: p, message: "query entry must be an object" });
				continue;
			}
			if (typeof q.query !== "string" || q.query.trim() === "") {
				issues.push({ path: `${p}.query`, message: "query must be a non-empty SQL string" });
				continue;
			}
			if (q.query.length > MAX_QUERY_CHARS) issues.push({ path: `${p}.query`, message: `query exceeds ${MAX_QUERY_CHARS} characters` });
			if (q.interval !== undefined && !(Number.isInteger(q.interval) && (q.interval as number) > 0)) {
				issues.push({ path: `${p}.interval`, message: "interval must be a positive integer (seconds)" });
			}
			if (q.platform !== undefined && typeof q.platform !== "string") issues.push({ path: `${p}.platform`, message: "platform must be a string" });
			queries.push({
				name: qName,
				query: q.query,
				...(typeof q.interval === "number" ? { interval: q.interval } : {}),
				...(typeof q.platform === "string" ? { platform: q.platform } : {}),
			});
		}
		if (issues.length > 0) return { ok: false, issues };
		return { ok: true, issues: [], manifest: { name, queries } };
	},

	name(manifest) {
		return slugify(manifest.name) || "osquery-pack";
	},

	classify(manifest) {
		return manifest.queries.map((q) => ({ tool: q.name, ...classifyOsquerySql(q.query) }));
	},
};
