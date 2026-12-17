// SPDX-License-Identifier: Apache-2.0
/**
 * Taint-tagged memory hygiene: blocks cross-session storage poisoning.
 *
 * Agent memory (scratchpads, cached tool output, retrieved documents) is
 * partitioned by (session, taint). A partition key is fixed when a handle is
 * opened, and every read or write through that handle stays inside it:
 *
 *   - a value written in session A is invisible to session B, so a page
 *     that poisons one session's memory cannot reach the next session;
 *   - untrusted/external data lives in its own partition and can never be
 *     read back through a trusted/internal handle, so taint cannot be
 *     laundered by a write-then-read round trip;
 *   - a trusted handle may *demote* a value into the untrusted partition
 *     (taint only grows), never the reverse.
 *
 * The backend is pluggable: memory for tests, an OPFS append log per
 * partition in production (internal/cove/partition.ts).
 */

import type { ReefOrigin } from "./reef";

export interface PartitionKey {
	readonly session: string;
	readonly taint: ReefOrigin;
}

export interface PartitionBackend {
	get(partition: PartitionKey, key: string): Promise<string | undefined>;
	set(partition: PartitionKey, key: string, value: string): Promise<void>;
	keys(partition: PartitionKey): Promise<readonly string[]>;
}

const SESSION_RE = /^[A-Za-z0-9_-]{4,128}$/;
const KEY_RE = /^[A-Za-z0-9_.:/-]{1,256}$/;

export function assertPartitionKey(p: PartitionKey): void {
	if (!SESSION_RE.test(p.session)) throw new Error("memory hygiene: session id must match [A-Za-z0-9_-]{4,128}");
	if (p.taint !== "trusted/internal" && p.taint !== "untrusted/external") throw new Error("memory hygiene: unknown taint partition");
}

/** Throws unless two partition keys are identical. */
export function assertSamePartition(a: PartitionKey, b: PartitionKey): void {
	if (a.session !== b.session) throw new Error("memory hygiene: cross-session access refused");
	if (a.taint !== b.taint) throw new Error("memory hygiene: cross-taint access refused");
}

export interface TaintedMemory {
	readonly partition: PartitionKey;
	read(key: string): Promise<string | undefined>;
	write(key: string, value: string): Promise<void>;
	keys(): Promise<readonly string[]>;
	/** Copies a value into this session's untrusted partition. Taint only grows. */
	demote(key: string): Promise<void>;
}

export function openTaintedMemory(backend: PartitionBackend, partition: PartitionKey): TaintedMemory {
	assertPartitionKey(partition);
	const fixed: PartitionKey = Object.freeze({ session: partition.session, taint: partition.taint });
	const checkKey = (key: string) => {
		if (!KEY_RE.test(key)) throw new Error("memory hygiene: invalid key");
	};
	return {
		partition: fixed,
		read: async (key) => {
			checkKey(key);
			return backend.get(fixed, key);
		},
		write: async (key, value) => {
			checkKey(key);
			await backend.set(fixed, key, value);
		},
		keys: () => backend.keys(fixed),
		demote: async (key) => {
			checkKey(key);
			if (fixed.taint === "untrusted/external") return;
			const value = await backend.get(fixed, key);
			if (value !== undefined) await backend.set({ session: fixed.session, taint: "untrusted/external" }, key, value);
		},
	};
}

/** In-memory backend: tests, SSR, and browsers without OPFS. */
export function memoryPartitionBackend(): PartitionBackend {
	const store = new Map<string, Map<string, string>>();
	const id = (p: PartitionKey) => `${p.taint}|${p.session}`;
	const bucket = (p: PartitionKey) => {
		assertPartitionKey(p);
		let b = store.get(id(p));
		if (!b) store.set(id(p), (b = new Map()));
		return b;
	};
	return {
		get: async (p, k) => bucket(p).get(k),
		set: async (p, k, v) => void bucket(p).set(k, v),
		keys: async (p) => [...bucket(p).keys()].sort(),
	};
}
