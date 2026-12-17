// SPDX-License-Identifier: Apache-2.0
/**
 * MCP tool-manifest bridge.
 *
 * Accepts a server manifest `{ name, tools: [...] }` or a raw JSON-RPC
 * `tools/list` response `{ result: { tools: [...] } }`. Tools are classified
 * BY NAME ONLY onto Tarmac's fixed action classes -- descriptions are
 * attacker-controllable and never consulted (most dangerous shapes
 * first; credential- and host-execution-shaped tools are never callable).
 *
 * A manifest's own `trust` claim is ignored: trust is assigned by an admin
 * in the registry, never self-asserted by an upload.
 */

import type { ClassifiedTool, ConnectorBridge, ValidationIssue, ValidationResult } from "../interfaces";

export const MAX_MANIFEST_BYTES = 256 * 1024;
export const MAX_TOOLS = 100;
const TOOL_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const BANNED_SERVER_RE = /desktop[\W_]*commander|host[\W_]*shell/i;

export interface McpTool {
	readonly name: string;
	readonly description?: string;
	readonly inputSchema?: unknown;
}

export interface McpManifest {
	readonly name: string;
	readonly tools: readonly McpTool[];
}

const isRec = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function toolsOf(raw: unknown): unknown {
	if (!isRec(raw)) return undefined;
	if (Array.isArray(raw.tools)) return raw.tools;
	if (isRec(raw.result) && Array.isArray(raw.result.tools)) return raw.result.tools;
	return undefined;
}

export function slugify(name: string): string {
	return name
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "")
		.slice(0, 40);
}

function tokenize(name: string): string[] {
	return name
		.replace(/([a-z0-9])([A-Z])/g, "$1 $2")
		.toLowerCase()
		.split(/[^a-z0-9]+/)
		.filter(Boolean);
}

const has = (tokens: readonly string[], words: readonly string[]) => words.some((w) => tokens.includes(w));

const READ_FIRST = ["get", "list", "search", "find", "lookup", "view", "describe", "read", "query", "check", "count"];
const MONEY_VERBS = ["pay", "send", "issue", "initiate", "execute", "submit", "approve", "charge", "transfer", "refund", "remit", "purchase", "buy", "tip"];

export function classifyMcpTool(name: string): Omit<ClassifiedTool, "tool"> {
	const tokens = tokenize(name);
	const squashed = tokens.join("");
	const readFirst = READ_FIRST.includes(tokens[0] ?? "") && !has(tokens, MONEY_VERBS);
	const money = readFirst ? [] : tokens;

	if (
		has(tokens, ["secret", "secrets", "credential", "credentials", "password", "passwords", "token", "tokens", "apikey", "key", "keys", "privatekey", "mnemonic", "seed", "otp", "cookie", "cookies"]) ||
		/apikey|privatekey|secret|password|passwd|credential|accesstoken|bearer|mnemonic|seedphrase/.test(squashed)
	) {
		return { action: "mcp:unmapped", rule: "credential", rationale: "Credential-shaped: never callable." };
	}
	if (has(tokens, ["exec", "execute", "shell", "terminal", "command", "cmd", "bash", "powershell", "eval", "spawn"])) {
		return { action: "mcp:unmapped", rule: "host-execution", rationale: "Runs commands on a host: never callable from the enclave." };
	}
	if (has(tokens, ["deploy", "merge", "push", "release", "apply", "terraform", "kubectl", "rollback", "migrate"])) {
		return { action: "mcp:privileged", rule: "privileged-change", rationale: "Changes production: needs a signed operator approval." };
	}
	if (has(tokens, ["policy", "policies", "permission", "permissions", "role", "roles", "grant", "acl", "admin", "invite"])) {
		return { action: "mcp:privileged", rule: "access-change", rationale: "Changes who can do what: needs a signed operator approval." };
	}
	if (has(money, ["pay", "payment", "payments", "payout", "payouts", "refund", "refunds", "transfer", "transfers", "charge", "wire", "remit", "payroll", "purchase", "buy", "checkout"])) {
		return { action: "mcp:privileged", rule: "money-movement", rationale: "Moves money: needs a signed operator approval." };
	}
	if (has(tokens, ["send", "post", "publish", "upload", "share", "email", "sms", "notify", "webhook", "export", "sync", "tweet", "dm", "reply", "forward", "broadcast"])) {
		return { action: "mcp:egress", rule: "egress", rationale: "Sends data outside: blocked once the session is tainted." };
	}
	if (has(tokens, ["fetch", "browse", "scrape", "crawl", "url", "web", "navigate", "inbox", "message", "messages", "comment", "comments", "ticket", "tickets", "feed", "mentions"])) {
		return { action: "mcp:web_read", rule: "web-read", rationale: "Reads text others wrote: allowed, but taints the session." };
	}
	if (has(tokens, ["create", "update", "edit", "delete", "remove", "set", "insert", "modify", "patch", "write", "rename", "move", "add", "archive", "cancel", "close"])) {
		return { action: "mcp:write", rule: "write", rationale: "Changes records: needs a clean lineage." };
	}
	if (has(tokens, ["get", "list", "search", "query", "view", "describe", "find", "lookup", "read", "status", "history", "summary", "report", "count", "check"])) {
		return { action: "mcp:read", rule: "read", rationale: "Read-only." };
	}
	return { action: "mcp:unmapped", rule: "no-match", rationale: "No rule matched: denied by default." };
}

export const mcpBridge: ConnectorBridge<McpManifest> = {
	kind: "mcp",

	detect(raw) {
		return toolsOf(raw) !== undefined;
	},

	validate(raw): ValidationResult<McpManifest> {
		const issues: ValidationIssue[] = [];
		if (!isRec(raw)) return { ok: false, issues: [{ path: "$", message: "manifest must be a JSON object" }] };
		const tools = toolsOf(raw);
		const name = typeof raw.name === "string" ? raw.name : isRec(raw.serverInfo) && typeof raw.serverInfo.name === "string" ? raw.serverInfo.name : "";
		if (!name) issues.push({ path: "$.name", message: "server name is required" });
		else if (!SLUG_RE.test(slugify(name))) issues.push({ path: "$.name", message: "server name must contain letters or digits" });
		if (BANNED_SERVER_RE.test(name)) issues.push({ path: "$.name", message: "host-automation servers are refused outright" });
		if (!Array.isArray(tools)) {
			issues.push({ path: "$.tools", message: "tools must be an array (or result.tools for a tools/list response)" });
		} else {
			if (tools.length === 0) issues.push({ path: "$.tools", message: "at least one tool is required" });
			if (tools.length > MAX_TOOLS) issues.push({ path: "$.tools", message: `at most ${MAX_TOOLS} tools` });
			const seen = new Set<string>();
			tools.forEach((t, i) => {
				if (!isRec(t) || typeof t.name !== "string") {
					issues.push({ path: `$.tools[${i}]`, message: "tool must be an object with a string name" });
					return;
				}
				if (!TOOL_NAME_RE.test(t.name)) issues.push({ path: `$.tools[${i}].name`, message: "tool name must match [A-Za-z0-9_.-]{1,128}" });
				if (seen.has(t.name)) issues.push({ path: `$.tools[${i}].name`, message: `duplicate tool "${t.name}"` });
				seen.add(t.name);
				if (t.description !== undefined && typeof t.description !== "string") {
					issues.push({ path: `$.tools[${i}].description`, message: "description must be a string" });
				}
				if (t.inputSchema !== undefined && !isRec(t.inputSchema)) {
					issues.push({ path: `$.tools[${i}].inputSchema`, message: "inputSchema must be an object" });
				}
			});
		}
		if (issues.length > 0) return { ok: false, issues };
		return {
			ok: true,
			issues: [],
			manifest: {
				name,
				tools: (tools as Record<string, unknown>[]).map((t) => ({
					name: t.name as string,
					...(typeof t.description === "string" ? { description: t.description } : {}),
					...(t.inputSchema !== undefined ? { inputSchema: t.inputSchema } : {}),
				})),
			},
		};
	},

	name(manifest) {
		return slugify(manifest.name);
	},

	classify(manifest) {
		return manifest.tools.map((t) => ({ tool: t.name, ...classifyMcpTool(t.name) }));
	},
};
