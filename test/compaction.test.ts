// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { createSigningIdentity, GENESIS_HASH, memoryAppendLog } from "../src/index";
import { openCoveLedger, verifyCoveEntries } from "../src/internal/cove";
import { DEFAULT_STORAGE_BUDGET, planStorageCompaction } from "../src/internal/tide";

const GB = 1024 ** 3;
const MB = 1024 ** 2;

describe("cove ledger anchored after compaction", () => {
	it("a retained tail verifies against the archived anchor, keeps appending from it, and refuses any other anchor", async () => {
		const id = await createSigningIdentity();
		const log = memoryAppendLog();
		const ledger = await openCoveLedger(log, id);
		for (let i = 0; i < 6; i++) await ledger.append("step", { i }, "trusted/internal");
		const all = ledger.entries();
		const archived = all.slice(0, 4);
		const tail = all.slice(4);
		const anchor = { seq: archived.at(-1)!.seq, hash: archived.at(-1)!.hash };

		expect(await verifyCoveEntries(tail)).toMatchObject({ ok: false, reason: "seq 4 at index 0" });
		expect(await verifyCoveEntries(tail, anchor)).toEqual({ ok: true, head: all.at(-1)!.hash, count: 2 });
		expect(await verifyCoveEntries(tail, { seq: 3, hash: GENESIS_HASH })).toMatchObject({ ok: false, reason: "prevHash does not link to the previous entry" });
		expect(await verifyCoveEntries(tail, { seq: 2, hash: anchor.hash })).toMatchObject({ ok: false, at: 0 });
		expect(await verifyCoveEntries(tail, { seq: -1, hash: anchor.hash })).toMatchObject({ ok: false, reason: "anchor is malformed" });
		expect(await verifyCoveEntries(tail, { seq: 3, hash: "x" })).toMatchObject({ ok: false, reason: "anchor is malformed" });

		const lines = (await log.lines()).slice(4);
		const reopened = await openCoveLedger(memoryAppendLog(lines), id, undefined, { anchor });
		const next = await reopened.append("step", { i: 6 }, "trusted/internal");
		expect(next.seq).toBe(6);
		expect(next.prevHash).toBe(all.at(-1)!.hash);
		await expect(openCoveLedger(memoryAppendLog(lines), id)).rejects.toThrow(/seq 4 at index 0/);

		const empty = await openCoveLedger(memoryAppendLog(), id, undefined, { anchor });
		expect(empty.head()).toEqual(anchor);
		expect((await empty.append("step", {}, "trusted/internal")).seq).toBe(4);
	});
});

describe("tide storage budget", () => {
	it("defaults: 512 GB device, 40 GB floor, 256 MiB ledger cap", () => {
		expect(DEFAULT_STORAGE_BUDGET).toEqual({ deviceCapacityBytes: 512 * GB, diskFloorBytes: 40 * GB, maxLedgerBytes: 256 * MB });
	});

	it("compacts an oversized ledger, blocks inference below the disk floor, fails closed on bad readings", () => {
		expect(planStorageCompaction({ ledgerBytes: 10 * MB, diskFreeBytes: 100 * GB })).toEqual({ compact: false, blockInference: false, reasons: [] });
		expect(planStorageCompaction({ ledgerBytes: 300 * MB, diskFreeBytes: 100 * GB })).toEqual({ compact: true, blockInference: false, reasons: ["ledger_over_cap"] });
		expect(planStorageCompaction({ ledgerBytes: 10 * MB, diskFreeBytes: 39 * GB })).toEqual({ compact: true, blockInference: true, reasons: ["disk_below_floor"] });
		expect(planStorageCompaction({ ledgerBytes: 300 * MB, diskFreeBytes: 1 * GB }).reasons).toEqual(["ledger_over_cap", "disk_below_floor"]);
		expect(planStorageCompaction({ ledgerBytes: 10, diskFreeBytes: 10 * GB }, { diskFloorBytes: 5 * GB, maxLedgerBytes: 5 })).toMatchObject({ compact: true, blockInference: false });
		for (const bad of [{ ledgerBytes: -1, diskFreeBytes: 1 }, { ledgerBytes: Number.NaN, diskFreeBytes: 1 }, { ledgerBytes: 1 }, null]) {
			expect(planStorageCompaction(bad as never)).toEqual({ compact: true, blockInference: true, reasons: ["reading_invalid"] });
		}
		expect(planStorageCompaction({ ledgerBytes: 1, diskFreeBytes: 1 }, { diskFloorBytes: Number.POSITIVE_INFINITY })).toMatchObject({ reasons: ["reading_invalid"] });
	});
});
