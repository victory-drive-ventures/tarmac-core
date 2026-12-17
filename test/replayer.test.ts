// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { createSigningIdentity } from "../src/crypto";
import { memoryAppendLog } from "../src/ledger/append-log";
import { openCoveLedger } from "../src/internal/cove";
import { InDoubtStepError, NonDeterminismError, OpfsEventHistoryReplayer, rebuildSession, stepKey } from "../src/internal/hangar";

const T = () => "2026-12-15T00:00:00.000Z";

/** A three-step agent run: model call, human approval, CRM write. Counts real executions. */
function agent(calls: Record<string, number>, crashAt?: string) {
	const run = (name: string, value: unknown) => async () => {
		calls[name] = (calls[name] ?? 0) + 1;
		if (crashAt === name) throw new Error(`crash during ${name}`);
		return value;
	};
	return async (r: OpfsEventHistoryReplayer) => {
		const draft = await r.step("model.complete", { prompt_sha256: "p1" }, run("model", { text: "Close the deal at $40k" }), { kind: "model", mutating: false });
		const ok = await r.step("human.approve", { draft: draft.result }, run("approval", { approved: true, by: "kid-approver" }), { kind: "approval", mutating: false });
		const write = await r.step("crm.update", { stage: "won", amount: 40000, approved: ok.result }, run("crm", { id: "opp-7", ok: true }));
		return [draft, ok, write];
	};
}

describe("OpfsEventHistoryReplayer", () => {
	it("records a run, then replays it without executing any step again", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const calls: Record<string, number> = {};
		const first = await agent(calls)(await OpfsEventHistoryReplayer.open(await openCoveLedger(log, id, T), "s-1"));
		expect(first.map((o) => o.replayed)).toEqual([false, false, false]);
		const again = await agent(calls)(await OpfsEventHistoryReplayer.open(await openCoveLedger(memoryAppendLog(await log.lines()), id, T), "s-1"));
		expect(again.map((o) => o.replayed)).toEqual([true, true, true]);
		expect(again[2]!.result).toEqual({ id: "opp-7", ok: true });
		expect(calls).toEqual({ model: 1, approval: 1, crm: 1 });
	});

	it("resumes at the exact unexecuted step after a crash", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const calls: Record<string, number> = {};
		// Crash inside the CRM write: model and approval are complete, crm is scheduled (in doubt).
		await expect(agent(calls, "crm")(await OpfsEventHistoryReplayer.open(await openCoveLedger(log, id, T), "s-2"))).rejects.toThrow(/crash during crm/);
		const r = await OpfsEventHistoryReplayer.open(await openCoveLedger(memoryAppendLog(await log.lines()), id, T), "s-2");
		expect(r.history.resumeAt).toBe(2);
		expect(r.history.inDoubt.map((s) => s.tool)).toEqual(["crm.update"]);
		// A mutating in-doubt step is not silently re-run.
		await expect(agent(calls)(r)).rejects.toBeInstanceOf(InDoubtStepError);
		expect(calls).toEqual({ model: 1, approval: 1, crm: 1 });
	});

	it("an operator resolves an in-doubt step with the confirmed result, or an idempotent retry", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const calls: Record<string, number> = {};
		await expect(agent(calls, "crm")(await OpfsEventHistoryReplayer.open(await openCoveLedger(log, id, T), "s-3"))).rejects.toThrow();
		const ledger = await openCoveLedger(memoryAppendLog(await log.lines()), id, T);
		const r = await OpfsEventHistoryReplayer.open(ledger, "s-3");
		await r.step("model.complete", { prompt_sha256: "p1" }, async () => "never", { kind: "model", mutating: false });
		await r.step("human.approve", { draft: { text: "Close the deal at $40k" } }, async () => "never", { kind: "approval", mutating: false });
		const confirmed = await r.step("crm.update", { stage: "won", amount: 40000, approved: { approved: true, by: "kid-approver" } }, async () => "never", { resolveInDoubt: { kind: "result", value: { id: "opp-7", ok: true, confirmed: "out-of-band" } } });
		expect(confirmed.result).toEqual({ id: "opp-7", ok: true, confirmed: "out-of-band" });
		expect(calls).toEqual({ model: 1, approval: 1, crm: 1 });
		const rebuilt = await rebuildSession(ledger.entries(), "s-3");
		expect(rebuilt.inDoubt).toEqual([]);
		expect(rebuilt.resumeAt).toBe(3);
	});

	it("detects a run that diverged from its history", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		await agent({})(await OpfsEventHistoryReplayer.open(await openCoveLedger(log, id, T), "s-4"));
		const r = await OpfsEventHistoryReplayer.open(await openCoveLedger(memoryAppendLog(await log.lines()), id, T), "s-4");
		await expect(r.step("model.complete", { prompt_sha256: "DIFFERENT" }, async () => 1, { kind: "model", mutating: false })).rejects.toBeInstanceOf(NonDeterminismError);
	});

	it("Continue-As-New seals the carried state and restarts step indices", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const ledger = await openCoveLedger(log, id, T);
		const r = await OpfsEventHistoryReplayer.open(ledger, "s-5");
		for (let i = 0; i < 3; i++) await r.step("loop.tick", { i }, async () => i, { mutating: false });
		const cp = await r.checkpoint({ total: 3 });
		expect(cp.epoch).toBe(1);
		const after = await r.step("loop.tick", { i: 0 }, async () => "epoch1", { mutating: false });
		expect(after.stepIndex).toBe(0);
		const reopened = await OpfsEventHistoryReplayer.open(await openCoveLedger(memoryAppendLog(await log.lines()), id, T), "s-5");
		expect(reopened.epoch).toBe(1);
		expect(reopened.history.carriedStateSha256).toBe(cp.carriedStateSha256);
		expect((await reopened.step("loop.tick", { i: 0 }, async () => "rerun", { mutating: false })).result).toBe("epoch1");
	});

	it("checkpoint refuses while a step is in doubt; sessions are isolated", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const ledger = await openCoveLedger(log, id, T);
		const a = await OpfsEventHistoryReplayer.open(ledger, "s-6a");
		await expect(a.step("pay.send", { amt: 1 }, async () => { throw new Error("network"); })).rejects.toThrow();
		await expect(a.checkpoint({})).rejects.toThrow(/in-doubt/);
		const b = await OpfsEventHistoryReplayer.open(ledger, "s-6b");
		expect(b.history.steps).toEqual([]);
	});

	it("refuses a tampered history and a forged result", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		await agent({})(await OpfsEventHistoryReplayer.open(await openCoveLedger(log, id, T), "s-7"));
		const lines = [...(await log.lines())];
		const forged = JSON.parse(lines[5]!);
		forged.body.result = { id: "opp-7", ok: true, amount: 1 };
		await expect(rebuildSession([...lines.slice(0, 5), JSON.stringify(forged)].map((l) => JSON.parse(l)), "s-7")).rejects.toThrow(/refused/);
	});

	it("step keys match the idempotency key formula", async () => {
		const k = await stepKey("s-1", 3, "crm.update", { b: 2, a: 1 });
		expect(k).toBe(await stepKey("s-1", 3, "crm.update", { a: 1, b: 2 }));
		expect(k).toMatch(/^[0-9a-f]{64}$/);
		await expect(stepKey("s", -1, "t", {})).rejects.toThrow();
	});
});
