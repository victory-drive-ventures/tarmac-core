// SPDX-License-Identifier: Apache-2.0
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { compileRegoToWasm, CORE_POLICIES_DIR } from "../src/build/compile";
import { canonicalStringify, createWasmPolicy, decideJetway, JETWAY_ENTRYPOINT, toGateDecision, type JetwayPolicyInput, type PolicyProvider } from "../src/index";

// The compiled jetway_admission.rego and decideJetway() must agree on every
// input in the cross product below (the TypeScript is the built-in floor,
// the Rego the deployable policy; admitJetway combines them restrict-only).

let policy: PolicyProvider;

beforeAll(async () => {
	const compiled = await compileRegoToWasm({ name: "jetway", entrypoint: JETWAY_ENTRYPOINT, roots: [join(CORE_POLICIES_DIR, "primitives")] });
	policy = await createWasmPolicy(compiled.wasm.slice().buffer, JETWAY_ENTRYPOINT);
});

const ACTIONS = ["mcp:read", "mcp:web_read", "mcp:write", "mcp:egress", "mcp:privileged", "mcp:unmapped", "osquery:select", "osquery:sensitive", "osquery:mutation"];

describe("jetway admission: compiled Rego == decideJetway", () => {
	it("agrees on status, reason_code, blast_radius and reason across the input space", () => {
		const inputs: JetwayPolicyInput[] = [];
		for (const action of ACTIONS)
			for (const frame_valid of [true, false])
				for (const bound of [true, false])
					for (const covers of [true, false])
						for (const evaluated of [true, false])
							for (const origin of ["trusted/internal", "untrusted/external", "unknown"])
								inputs.push({
									frame_valid,
									tool: "t",
									action,
									visa: { bound, covers, code: bound ? "visa_bound" : "dpop_replay" },
									reef: { evaluated, origin, verified: true },
								});
		const disagreements = inputs.filter((i) => {
			const a = toGateDecision(policy.evaluate(i));
			const b = decideJetway(i);
			return canonicalStringify(a) !== canonicalStringify(b);
		});
		expect(inputs.length).toBe(ACTIONS.length * 48);
		expect(disagreements).toEqual([]);
	});

	it("denies malformed inputs", () => {
		for (const bad of [{}, null, { frame_valid: true }, { frame_valid: true, action: "mcp:read", visa: { bound: "yes", covers: true } }]) {
			expect(toGateDecision(policy.evaluate(bad)).allow).toBe(false);
		}
	});
});
