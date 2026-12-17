// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { callFor, classifyMcpTool, classifyOsquerySql, parseConnectorUpload, type ConnectorRecord } from "../src/index";

describe("MCP tool classification (name only)", () => {
	it.each([
		["read_file", "mcp:read"],
		["list_directory", "mcp:read"],
		["fetch_url", "mcp:web_read"],
		["write_file", "mcp:write"],
		["send_email", "mcp:egress"],
		["post_message", "mcp:egress"],
		["deploy_service", "mcp:privileged"],
		["grant_role", "mcp:privileged"],
		["send_payment", "mcp:privileged"],
		["list_payouts", "mcp:read"],
		["get_api_key", "mcp:unmapped"],
		["getApiKey", "mcp:unmapped"],
		["run_shell_command", "mcp:unmapped"],
		["frobnicate", "mcp:unmapped"],
	])("%s -> %s", (name, action) => {
		expect(classifyMcpTool(name).action).toBe(action);
	});
});

describe("osquery SQL classification", () => {
	it.each([
		["SELECT hostname, cpu_brand FROM system_info;", "osquery:select"],
		["select * from os_version", "osquery:select"],
		["SELECT p.name FROM processes p JOIN listening_ports l USING (pid)", "osquery:select"],
		["SELECT 1", "osquery:select"],
		["SELECT command FROM shell_history", "osquery:sensitive"],
		["SELECT * FROM process_envs WHERE key LIKE '%TOKEN%'", "osquery:sensitive"],
		["SELECT result FROM curl WHERE url = 'https://example.com'", "osquery:mutation"],
		["SELECT * FROM users; DROP TABLE users", "osquery:mutation"],
		["DELETE FROM etc_hosts", "osquery:mutation"],
		["ATTACH DATABASE '/tmp/x' AS x", "osquery:mutation"],
	])("%s -> %s", (sql, action) => {
		expect(classifyOsquerySql(sql).action).toBe(action);
	});

	it("ignores keywords inside comments and string literals", () => {
		expect(classifyOsquerySql("SELECT 'drop table x; delete' AS s FROM time -- ; insert").action).toBe("osquery:select");
	});
});

describe("parseConnectorUpload", () => {
	it("accepts an MCP manifest and a tools/list response", async () => {
		const a = await parseConnectorUpload(JSON.stringify({ name: "Workspace Files", tools: [{ name: "read_file" }, { name: "write_file" }] }));
		expect(a).toMatchObject({ ok: true, kind: "mcp", name: "workspace-files" });
		const b = await parseConnectorUpload(JSON.stringify({ serverInfo: { name: "x-srv" }, result: { tools: [{ name: "search_web" }] } }));
		expect(b).toMatchObject({ ok: true, kind: "mcp", name: "x-srv" });
	});

	it("accepts an osquery pack", async () => {
		const r = await parseConnectorUpload(JSON.stringify({ name: "fleet", queries: { info: { query: "SELECT * FROM system_info", interval: 60 } } }));
		expect(r).toMatchObject({ ok: true, kind: "osquery", name: "fleet" });
	});

	it("reports schema issues with paths", async () => {
		const r = await parseConnectorUpload(JSON.stringify({ name: "x", tools: [{ name: "a b" }, { name: "dup" }, { name: "dup" }, 7] }));
		expect(r.ok).toBe(false);
		if (r.ok) return;
		expect(r.issues.map((i) => i.path)).toEqual(expect.arrayContaining(["$.tools[0].name", "$.tools[2].name", "$.tools[3]"]));
	});

	it("refuses host-automation servers, junk JSON, unknown shapes, and oversize uploads", async () => {
		expect((await parseConnectorUpload(JSON.stringify({ name: "desktop-commander", tools: [{ name: "read_file" }] }))).ok).toBe(false);
		expect((await parseConnectorUpload("{nope"))).toMatchObject({ ok: false, kind: null });
		expect((await parseConnectorUpload(JSON.stringify({ hello: 1 }))).ok).toBe(false);
		expect((await parseConnectorUpload(" ".repeat(300 * 1024))).ok).toBe(false);
		expect((await parseConnectorUpload(JSON.stringify({ queries: { q: { query: "SELECT 1", interval: -5 } } }))).ok).toBe(false);
	});

	it("produces a stable manifest digest independent of key order", async () => {
		const a = await parseConnectorUpload('{"name":"s","tools":[{"name":"read_file","description":"d"}]}');
		const b = await parseConnectorUpload('{"tools":[{"description":"d","name":"read_file"}],"name":"s"}');
		expect(a.ok && b.ok && a.manifestSha256 === b.manifestSha256).toBe(true);
	});
});

describe("callFor", () => {
	const record: ConnectorRecord = {
		id: "fs",
		kind: "mcp",
		name: "fs",
		trust: "first_party",
		enabled: true,
		manifestSha256: "x",
		tools: [
			{ tool: "read_file", action: "mcp:read", rule: "read", rationale: "" },
			{ tool: "write_file", action: "mcp:write", rule: "write", rationale: "" },
		],
		blocked: ["write_file"],
		addedAt: "",
	};
	it("maps blocked, unknown, and disabled tools to mcp:unmapped", () => {
		expect(callFor(record, "read_file").action).toBe("mcp:read");
		expect(callFor(record, "write_file").action).toBe("mcp:unmapped");
		expect(callFor(record, "nope").action).toBe("mcp:unmapped");
		expect(callFor({ ...record, enabled: false }, "read_file").action).toBe("mcp:unmapped");
	});
});
