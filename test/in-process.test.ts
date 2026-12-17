// SPDX-License-Identifier: Apache-2.0
import { beforeAll, describe, expect, it } from "vitest";
import { compileRegoToWasm, coreGateTargets } from "../src/build/compile";
import { InProcessEnclaveHost } from "../src/enclave/in-process";
import { sha256Hex } from "../src/crypto";
import type { ConnectorCall, PolicySwapRequest } from "../src/interfaces";
import { verifyChain } from "../src/receipts";

let baseline: PolicySwapRequest;
let strict: PolicySwapRequest;

beforeAll(async () => {
	const [b, s] = await Promise.all(coreGateTargets().map((t) => compileRegoToWasm(t)));
	baseline = { bytes: b!.wasm.slice().buffer, expectedSha256: b!.sha256, origin: "build", label: "gate-baseline" };
	strict = { bytes: s!.wasm.slice().buffer, expectedSha256: s!.sha256, origin: "registry", label: "gate-strict@1.0.0" };
}, 120_000);

const call = (tool: string, action: ConnectorCall["action"], trust: "first_party" | "third_party" = "first_party"): ConnectorCall => ({
	connector: { kind: "mcp", id: "files", trust },
	tool,
	action,
	manifestValid: true,
});

describe("InProcessEnclaveHost runs the same runtime as the worker", () => {
	it("gates, taints, receipts, and exports a chain that verifies", async () => {
		const { host, status } = await InProcessEnclaveHost.start(baseline);
		expect(status.policy?.profile).toBe("baseline");
		expect(status.isolation.opfsSyncAccess).toBe(false);
		expect(status.sinkNote).toMatch(/in memory/);

		expect((await host.evaluate(call("read_file", "mcp:read"))).decision.status).toBe("ALLOW");
		expect((await host.evaluate(call("write_file", "mcp:write"))).decision.status).toBe("ALLOW");
		const web = await host.evaluate(call("fetch_url", "mcp:web_read", "third_party"));
		expect(web.taint).toContain("UNTRUSTED_EXTERNAL");
		const blocked = await host.evaluate(call("write_file", "mcp:write"));
		expect(blocked.decision).toMatchObject({ status: "DENY", reason_code: "untrusted_lineage_blocks_sink" });

		const dry = await host.evaluate(call("read_file", "mcp:read"), { dryRun: true });
		expect(dry.receipt).toBeUndefined();

		const bundle = await host.exportReceipts("standard-chromium");
		expect(bundle.count).toBe(5); // build load + 4 decisions (the dry run is not receipted)
		const chain = await verifyChain(bundle.receipts);
		expect(chain.ok).toBe(true);
		expect(bundle.head).toBe(bundle.receipts.at(-1)!.receiptHash);
	});

	it("swaps policy atomically with digest check, and refuses a mismatched digest", async () => {
		const { host } = await InProcessEnclaveHost.start(baseline);
		const bad = await host.swapPolicy({ ...strict, expectedSha256: await sha256Hex("not the wasm") });
		expect(bad.ok).toBe(false);
		expect((await host.status()).policy?.profile).toBe("baseline");

		const good = await host.swapPolicy(strict);
		expect(good.ok).toBe(true);
		expect((await host.status()).policy?.profile).toBe("strict");
		const egress = await host.evaluate(call("post", "mcp:egress"));
		expect(egress.decision.status).toBe("STEP_UP");
	});

	it("fails closed with no policy, serializes concurrent ops, and emits receipt events", async () => {
		const { host } = await InProcessEnclaveHost.start(null);
		const seen: number[] = [];
		host.subscribe((e) => {
			if (e.type === "receipt") seen.push(e.receipt.payload.seq);
		});
		const outcomes = await Promise.all(Array.from({ length: 8 }, (_, i) => host.evaluate(call(`t${i}`, "mcp:read"))));
		expect(outcomes.every((o) => o.decision.reason_code === "no_policy_loaded")).toBe(true);
		expect(seen).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
		expect((await verifyChain((await host.exportReceipts("standard-chromium")).receipts)).ok).toBe(true);
		host.dispose();
		await expect(host.status()).rejects.toThrow(/disposed/);
	});
});
