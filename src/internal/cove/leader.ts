// SPDX-License-Identifier: Apache-2.0
/**
 * cove / leader: single-writer serialization of one OPFS ledger across tabs.
 *
 * Two tabs that each open the same hash-chained ledger and append would both
 * extend the same head and fork the chain. Here only the tab that holds the
 * Web Lock `name` (navigator.locks, exclusive) opens the ledger and appends.
 * Every other tab is a follower: it posts its append over a BroadcastChannel
 * and waits for the leader's reply. When the leader tab closes, the lock is
 * released, the next waiting tab is elected, announces itself, and followers
 * re-send whatever is still pending. The leader de-duplicates by request id,
 * so a re-sent request is never appended twice.
 *
 * Lock manager and channel are injected (navigator.locks and
 * `new BroadcastChannel(name)` in a browser; in-memory fakes in tests).
 */

import type { ReefOrigin } from "../../primitives/reef";
import type { CoveEntry, CoveLedger } from "./ledger";

export interface LockManagerLike {
	request(name: string, options: { mode: "exclusive" }, callback: () => Promise<unknown>): Promise<unknown>;
}

export interface ChannelLike {
	postMessage(message: unknown): void;
	addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
	removeEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
	close(): void;
}

type Msg =
	| { readonly t: "append"; readonly id: string; readonly kind: string; readonly body: unknown; readonly taint: ReefOrigin }
	| { readonly t: "result"; readonly id: string; readonly entry?: CoveEntry; readonly error?: string }
	| { readonly t: "leader" };

export interface CrossTabLedger {
	readonly isLeader: () => boolean;
	/** Resolves once this tab is leader (never, if it stays a follower). */
	readonly elected: Promise<void>;
	append(kind: string, body: unknown, taint: ReefOrigin): Promise<CoveEntry>;
	close(): Promise<void>;
}

export interface CrossTabOptions {
	readonly name: string;
	readonly locks: LockManagerLike;
	readonly channel: ChannelLike;
	/** Opens (and verifies) the ledger; called only in the leader tab. */
	readonly openLedger: () => Promise<CoveLedger>;
	readonly timeoutMs?: number;
	readonly newId?: () => string;
}

function randomId(): string {
	const b = crypto.getRandomValues(new Uint8Array(12));
	return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function openCrossTabLedger(o: CrossTabOptions): CrossTabLedger {
	const timeoutMs = o.timeoutMs ?? 10_000;
	const newId = o.newId ?? randomId;
	let ledger: CoveLedger | null = null;
	let closed = false;
	let release: () => void = () => {};
	let markElected: () => void = () => {};
	const elected = new Promise<void>((r) => (markElected = r));
	const pending = new Map<string, { msg: Msg; resolve: (e: CoveEntry) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }>();
	const done = new Map<string, Promise<CoveEntry>>();

	const lead = (id: string, kind: string, body: unknown, taint: ReefOrigin): Promise<CoveEntry> => {
		let p = done.get(id);
		if (!p) {
			if (!ledger) return Promise.reject(new Error("cove leader: not the leader"));
			p = ledger.append(kind, body, taint);
			done.set(id, p);
			if (done.size > 4096) done.delete(done.keys().next().value as string);
		}
		return p;
	};

	const onMessage = (event: { data: unknown }) => {
		const m = event.data as Msg;
		if (!m || typeof m !== "object") return;
		if (m.t === "append" && ledger) {
			lead(m.id, m.kind, m.body, m.taint).then(
				(entry) => o.channel.postMessage({ t: "result", id: m.id, entry } satisfies Msg),
				(err: unknown) => o.channel.postMessage({ t: "result", id: m.id, error: err instanceof Error ? err.message : String(err) } satisfies Msg),
			);
		} else if (m.t === "result") {
			const p = pending.get(m.id);
			if (!p) return;
			pending.delete(m.id);
			clearTimeout(p.timer);
			if (m.entry) p.resolve(m.entry);
			else p.reject(new Error(m.error ?? "cove leader: append failed"));
		} else if (m.t === "leader" && !ledger) {
			for (const p of pending.values()) o.channel.postMessage(p.msg);
		}
	};
	o.channel.addEventListener("message", onMessage);

	void o.locks
		.request(o.name, { mode: "exclusive" }, async () => {
			if (closed) return;
			ledger = await o.openLedger();
			// Anything this tab queued as a follower is now ours to append.
			for (const [id, p] of pending) {
				pending.delete(id);
				clearTimeout(p.timer);
				const m = p.msg as Extract<Msg, { t: "append" }>;
				lead(id, m.kind, m.body, m.taint).then(p.resolve, p.reject);
			}
			o.channel.postMessage({ t: "leader" } satisfies Msg);
			markElected();
			await new Promise<void>((r) => (release = r));
		})
		.catch(() => {});

	return {
		isLeader: () => ledger !== null,
		elected,
		append(kind, body, taint) {
			if (closed) return Promise.reject(new Error("cove leader: closed"));
			const id = newId();
			if (ledger) return lead(id, kind, body, taint);
			return new Promise<CoveEntry>((resolve, reject) => {
				const msg: Msg = { t: "append", id, kind, body, taint };
				const timer = setTimeout(() => {
					pending.delete(id);
					reject(new Error("cove leader: no leader answered"));
				}, timeoutMs);
				pending.set(id, { msg, resolve, reject, timer });
				o.channel.postMessage(msg);
			});
		},
		async close() {
			closed = true;
			o.channel.removeEventListener("message", onMessage);
			for (const p of pending.values()) {
				clearTimeout(p.timer);
				p.reject(new Error("cove leader: closed"));
			}
			pending.clear();
			if (ledger) {
				await ledger.close();
				ledger = null;
			}
			release();
			o.channel.close();
		},
	};
}
