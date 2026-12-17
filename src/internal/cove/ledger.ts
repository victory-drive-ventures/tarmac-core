// SPDX-License-Identifier: Apache-2.0
/**
 * cove / ledger: append-only, hash-chained, signed OPFS ledger.
 *
 *   entry.hash = SHA-256(canonical({seq, ts, taint, kind, body, prevHash, kid}))
 *   entry.sig  = ES256(entry.hash) by the custody key
 *
 * Every entry names the taint partition it belongs to, so an auditor can
 * see which records came from untrusted/external context. Opening a ledger
 * re-verifies the whole chain and refuses a tampered, reordered or forked
 * file rather than appending to it.
 *
 * Compaction: a ledger may start at an anchor instead of genesis, after its
 * earlier entries were archived (for example as tide segments). The anchor is
 * the last archived entry's {seq, hash}; the first retained entry must link to
 * it. Who supplies the anchor is the caller's trust decision: take it from a
 * verified archive, never from the retained file itself.
 */

import { canonicalStringify, jwkThumbprint, sha256Hex, signText, verifyText, type SigningIdentity } from "../../crypto";
import type { AppendLog } from "../../ledger/append-log";
import { GENESIS_HASH } from "../../receipts";
import type { ReefOrigin } from "../../primitives/reef";

export interface CoveEntry {
	readonly seq: number;
	readonly ts: string;
	readonly taint: ReefOrigin;
	readonly kind: string;
	readonly body: unknown;
	readonly prevHash: string;
	readonly kid: string;
	readonly hash: string;
	readonly sig: string;
	readonly publicKeyJwk: JsonWebKey;
}

/** The last archived entry: the retained tail starts at seq + 1 and links to hash. */
export interface CoveAnchor {
	readonly seq: number;
	readonly hash: string;
}

export type CoveVerification = { readonly ok: true; readonly head: string; readonly count: number } | { readonly ok: false; readonly at: number; readonly reason: string };

async function entryHash(e: Omit<CoveEntry, "hash" | "sig" | "publicKeyJwk">): Promise<string> {
	return sha256Hex(canonicalStringify({ seq: e.seq, ts: e.ts, taint: e.taint, kind: e.kind, body: e.body, prevHash: e.prevHash, kid: e.kid }));
}

export async function verifyCoveEntries(entries: readonly CoveEntry[], anchor: CoveAnchor | null = null): Promise<CoveVerification> {
	if (anchor && (!Number.isInteger(anchor.seq) || anchor.seq < 0 || !/^[0-9a-f]{64}$/.test(anchor.hash))) return { ok: false, at: 0, reason: "anchor is malformed" };
	let prev = anchor ? anchor.hash : GENESIS_HASH;
	const base = anchor ? anchor.seq + 1 : 0;
	for (const [i, e] of entries.entries()) {
		if (e.seq !== base + i) return { ok: false, at: i, reason: `seq ${e.seq} at index ${i}` };
		if (e.prevHash !== prev) return { ok: false, at: i, reason: "prevHash does not link to the previous entry" };
		if ((await entryHash(e)) !== e.hash) return { ok: false, at: i, reason: "entry hash does not match its contents" };
		if ((await jwkThumbprint(e.publicKeyJwk)) !== e.kid) return { ok: false, at: i, reason: "kid does not match the carried key" };
		if (!(await verifyText(e.publicKeyJwk, e.hash, e.sig))) return { ok: false, at: i, reason: "ES256 signature does not verify" };
		prev = e.hash;
	}
	return { ok: true, head: prev, count: entries.length };
}

export interface CoveLedger {
	head(): { readonly seq: number; readonly hash: string };
	append(kind: string, body: unknown, taint: ReefOrigin): Promise<CoveEntry>;
	entries(): readonly CoveEntry[];
	close(): Promise<void>;
}

/** Opens a ledger on `log`, verifying every existing entry first. */
export async function openCoveLedger(log: AppendLog, identity: SigningIdentity, now: () => string = () => new Date().toISOString(), options: { readonly anchor?: CoveAnchor | null } = {}): Promise<CoveLedger> {
	const anchor = options.anchor ?? null;
	const entries: CoveEntry[] = [];
	for (const line of await log.lines()) entries.push(JSON.parse(line) as CoveEntry);
	const check = await verifyCoveEntries(entries, anchor);
	if (!check.ok) throw new Error(`cove ledger refused: entry ${check.at}: ${check.reason}`);
	let queue: Promise<unknown> = Promise.resolve();
	const head = () => {
		const last = entries[entries.length - 1];
		return last ? { seq: last.seq, hash: last.hash } : anchor ? { seq: anchor.seq, hash: anchor.hash } : { seq: -1, hash: GENESIS_HASH };
	};
	return {
		head,
		entries: () => [...entries],
		append: (kind, body, taint) => {
			const run = async () => {
				if (taint !== "trusted/internal" && taint !== "untrusted/external") throw new Error("cove ledger: unknown taint");
				const h = head();
				const unsigned = { seq: h.seq + 1, ts: now(), taint, kind, body, prevHash: h.hash, kid: identity.kid };
				const hash = await entryHash(unsigned);
				const entry: CoveEntry = { ...unsigned, hash, sig: await signText(identity, hash), publicKeyJwk: identity.publicKeyJwk };
				await log.append(JSON.stringify(entry));
				entries.push(entry);
				return entry;
			};
			const next = queue.then(run);
			queue = next.catch(() => undefined);
			return next;
		},
		close: async () => {
			await queue;
			await log.close();
		},
	};
}
