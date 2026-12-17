// SPDX-License-Identifier: Apache-2.0
import { build } from "esbuild";
import { beforeAll, describe, expect, it } from "vitest";
import { compileRegoToWasm, coreGateTargets } from "../src/build/compile";
import { tarmacRegoEsbuild } from "../src/build/esbuild";
import { benchmarkPolicy, createWasmPolicy, toGateDecision, type PolicyProvider } from "../src/index";

const [baselineTarget, strictTarget] = coreGateTargets();
let baseline: PolicyProvider;
let strict: PolicyProvider;
let baselineSha = "";

const input = (action: string, over: Record<string, unknown> = {}) => ({
	action,
	connector: { kind: "mcp", id: "fs", trust: "first_party" },
	tool: "t",
	taint_lineage: ["INTERNAL_VERIFIED"],
	manifest_valid: true,
	...over,
});

beforeAll(async () => {
	const [b, s] = await Promise.all([compileRegoToWasm(baselineTarget!), compileRegoToWasm(strictTarget!)]);
	baselineSha = b.sha256;
	baseline = await createWasmPolicy(b.wasm.slice().buffer, "tarmac/gate/decision");
	strict = await createWasmPolicy(s.wasm.slice().buffer, "tarmac/gate/decision");
});

describe("compiled gate (Wasm) matches the Rego test contract", () => {
	it("hashes the module it loaded", () => {
		expect(baseline.sha256).toBe(baselineSha);
		expect(strict.sha256).not.toBe(baselineSha);
	});

	it.each([
		["mcp:read", {}, "ALLOW", "read_only"],
		["mcp:write", {}, "ALLOW", "write_clean_lineage"],
		["mcp:write", { taint_lineage: ["UNTRUSTED_EXTERNAL"] }, "DENY", "untrusted_lineage_blocks_sink"],
		["mcp:privileged", {}, "STEP_UP", "privileged_requires_step_up"],
		["mcp:unmapped", {}, "DENY", "unmapped_tool"],
		["osquery:sensitive", {}, "STEP_UP", "sensitive_table_requires_step_up"],
		["osquery:mutation", {}, "DENY", "osquery_mutation"],
		["mcp:read", { manifest_valid: "yes" }, "DENY", "manifest_invalid"],
		[42, {}, "DENY", "malformed_action"],
	])("baseline %s %j -> %s/%s", (action, over, status, code) => {
		const d = toGateDecision(baseline.evaluate(input(action as string, over)));
		expect(d.status).toBe(status);
		expect(d.reason_code).toBe(code);
		expect(d.profile).toBe("baseline");
	});

	it("bakes the strict profile into the strict module", () => {
		const d = toGateDecision(strict.evaluate(input("mcp:egress")));
		expect(d).toMatchObject({ status: "STEP_UP", reason_code: "strict_egress_requires_step_up", profile: "strict" });
		expect(toGateDecision(strict.evaluate(input("osquery:sensitive"))).status).toBe("DENY");
	});

	it("evaluates in well under a millisecond", () => {
		const us = benchmarkPolicy(baseline, input("mcp:read"), 2000);
		expect(us).toBeGreaterThan(0);
		expect(us).toBeLessThan(1000);
	});
});

describe("toGateDecision fails closed", () => {
	it.each([
		[undefined, "policy_no_result"],
		[null, "policy_malformed_result"],
		["ALLOW", "policy_malformed_result"],
		[{ allow: true, status: "DENY", reason_code: "x", blast_radius: "NONE" }, "policy_malformed_result"],
		[{ allow: true, status: "ALLOW", reason_code: "x", blast_radius: "HUGE" }, "policy_malformed_result"],
		[{ allow: "true", status: "ALLOW", reason_code: "x", blast_radius: "NONE" }, "policy_malformed_result"],
	])("%j -> DENY %s", (raw, code) => {
		expect(toGateDecision(raw)).toMatchObject({ allow: false, status: "DENY", reason_code: code });
	});
});

describe("esbuild plugin", () => {
	it("bundles tarmac-policy:<name> as the compiled Wasm bytes", async () => {
		const out = await build({
			stdin: { contents: 'import wasm from "tarmac-policy:gate-baseline"; export default wasm;', resolveDir: process.cwd() },
			bundle: true,
			write: false,
			format: "esm",
			plugins: [tarmacRegoEsbuild({ targets: coreGateTargets() })],
		});
		expect(out.outputFiles[0]!.text.length).toBeGreaterThan(10_000);
		await expect(
			build({
				stdin: { contents: 'import "tarmac-policy:nope";', resolveDir: process.cwd() },
				bundle: true,
				write: false,
				logLevel: "silent",
				plugins: [tarmacRegoEsbuild({ targets: coreGateTargets() })],
			}),
		).rejects.toThrow(/unknown Tarmac policy target/);
	});
});
