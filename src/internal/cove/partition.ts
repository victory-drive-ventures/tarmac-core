// SPDX-License-Identifier: Apache-2.0
/**
 * cove / partition: taint-partitioned OPFS storage.
 *
 * The OPFS backend for primitives/memory-hygiene. Each (session, taint)
 * partition is its own append-only log file:
 *
 *   cove.<trusted|untrusted>.<first 32 hex of SHA-256(session)>.ndjson
 *
 * Each line is {"k":key,"v":value}; a later line for a key supersedes an
 * earlier one, so nothing is ever rewritten in place. Partitions share no
 * file, so a handle bound to one partition has no byte path into another.
 * This module and cove/ledger.ts are the only places in src/internal that
 * touch OPFS directly (Semgrep `tarmac-cove-opfs-chokepoint`).
 */

import { sha256Hex } from "../../crypto";
import { openAppendLog, type AppendLog, type OpfsDirectoryLike } from "../../ledger/append-log";
import { assertPartitionKey, type PartitionBackend, type PartitionKey } from "../../primitives/memory-hygiene";

export async function partitionFileName(p: PartitionKey): Promise<string> {
	assertPartitionKey(p);
	const slug = p.taint === "trusted/internal" ? "trusted" : "untrusted";
	return `cove.${slug}.${(await sha256Hex(p.session)).slice(0, 32)}.ndjson`;
}

interface OpenPartition {
	readonly log: AppendLog;
	readonly values: Map<string, string>;
}

export interface CovePartitionOptions {
	/** OPFS directory; defaults to navigator.storage.getDirectory(). Tests inject a fake. */
	readonly dir?: OpfsDirectoryLike;
}

export function covePartitionBackend(options: CovePartitionOptions = {}): PartitionBackend & { close(): Promise<void> } {
	const open = new Map<string, Promise<OpenPartition>>();
	const partition = (p: PartitionKey): Promise<OpenPartition> => {
		const id = `${p.taint}|${p.session}`;
		let pending = open.get(id);
		if (!pending) {
			pending = (async () => {
				const log = await openAppendLog(await partitionFileName(p), { dir: options.dir });
				const values = new Map<string, string>();
				for (const line of await log.lines()) {
					try {
						const rec = JSON.parse(line) as { k?: unknown; v?: unknown };
						if (typeof rec.k === "string" && typeof rec.v === "string") values.set(rec.k, rec.v);
					} catch {
						// A malformed line is skipped, never trusted: it cannot have come from set().
					}
				}
				return { log, values };
			})();
			open.set(id, pending);
		}
		return pending;
	};
	return {
		get: async (p, k) => (await partition(p)).values.get(k),
		set: async (p, k, v) => {
			const part = await partition(p);
			await part.log.append(JSON.stringify({ k, v }));
			part.values.set(k, v);
		},
		keys: async (p) => [...(await partition(p)).values.keys()].sort(),
		close: async () => {
			for (const pending of open.values()) await (await pending).log.close();
			open.clear();
		},
	};
}
