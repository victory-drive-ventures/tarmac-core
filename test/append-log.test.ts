// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { memoryAppendLog, openAppendLog, type OpfsDirectoryLike, type OpfsFileHandleLike } from "../src/ledger/append-log";

/** Minimal in-memory OPFS: async writable streams with keepExistingData, and
 * (optionally) sync access handles. Records every write so tests can assert
 * that appends never rewrite earlier bytes. */
function fakeDir(options: { sync?: boolean; initial?: string } = {}) {
	let data = new TextEncoder().encode(options.initial ?? "");
	const writes: { at: number; length: number }[] = [];
	const file: OpfsFileHandleLike = {
		getFile: async () => ({ size: data.byteLength, arrayBuffer: async () => data.slice().buffer }),
		createWritable: async ({ keepExistingData } = {}) => {
			let buf = keepExistingData ? data.slice() : new Uint8Array();
			let pos = 0;
			return {
				seek: async (p) => void (pos = p),
				write: async (d) => {
					const bytes = typeof d === "string" ? new TextEncoder().encode(d) : d;
					writes.push({ at: pos, length: bytes.byteLength });
					const next = new Uint8Array(Math.max(buf.byteLength, pos + bytes.byteLength));
					next.set(buf);
					next.set(bytes, pos);
					buf = next;
					pos += bytes.byteLength;
				},
				truncate: async (n) => void (buf = buf.slice(0, n)),
				close: async () => void (data = buf),
			};
		},
		...(options.sync
			? {
					createSyncAccessHandle: async () => ({
						read: (b: Uint8Array, o?: { at?: number }) => (b.set(data.subarray(o?.at ?? 0, (o?.at ?? 0) + b.byteLength)), b.byteLength),
						write: (b: Uint8Array, o?: { at?: number }) => {
							const at = o?.at ?? 0;
							writes.push({ at, length: b.byteLength });
							const next = new Uint8Array(Math.max(data.byteLength, at + b.byteLength));
							next.set(data);
							next.set(b, at);
							data = next;
							return b.byteLength;
						},
						truncate: (n: number) => void (data = data.slice(0, n)),
						getSize: () => data.byteLength,
						flush: () => undefined,
						close: () => undefined,
					}),
				}
			: {}),
	};
	const dir: OpfsDirectoryLike = { getFileHandle: async () => file };
	return { dir, writes, text: () => new TextDecoder().decode(data) };
}

describe("append-only OPFS line log", () => {
	for (const sync of [false, true]) {
		const backend = sync ? "opfs-sync" : "opfs-async";
		it(`${backend}: appends at the end only, never rewriting earlier bytes`, async () => {
			const fs = fakeDir({ sync, initial: '{"a":1}\n' });
			const log = await openAppendLog("x.ndjson", { dir: fs.dir });
			expect(log.backend).toBe(backend);
			expect(await log.lines()).toEqual(['{"a":1}']);
			await log.append('{"b":2}');
			await log.append('{"c":3}');
			expect(fs.text()).toBe('{"a":1}\n{"b":2}\n{"c":3}\n');
			expect(fs.writes.map((w) => w.at)).toEqual([8, 16]);
		});

		it(`${backend}: torn tail is truncated on open, complete lines kept`, async () => {
			const fs = fakeDir({ sync, initial: '{"a":1}\n{"b":' });
			const log = await openAppendLog("x.ndjson", { dir: fs.dir });
			expect(log.recoveredBytes).toBe(5);
			expect(await log.lines()).toEqual(['{"a":1}']);
			await log.append('{"b":2}');
			expect(fs.text()).toBe('{"a":1}\n{"b":2}\n');
		});
	}

	it("serializes concurrent async appends in call order", async () => {
		const fs = fakeDir();
		const log = await openAppendLog("x.ndjson", { dir: fs.dir });
		const results = await Promise.all([1, 2, 3, 4, 5].map((n) => log.append(String(n))));
		expect(results.map((r) => r.index)).toEqual([0, 1, 2, 3, 4]);
		expect(fs.text()).toBe("1\n2\n3\n4\n5\n");
	});

	it("rejects lines containing newlines and keeps the log usable", async () => {
		const log = await openAppendLog("x.ndjson", { dir: fakeDir().dir });
		await expect(log.append("a\nb")).rejects.toThrow(/newlines/);
		await log.append("ok");
		expect(await log.lines()).toEqual(["ok"]);
		const mem = memoryAppendLog(["x"]);
		await expect(mem.append("y\r")).rejects.toThrow(/newlines/);
		expect(await mem.lines()).toEqual(["x"]);
	});
});
