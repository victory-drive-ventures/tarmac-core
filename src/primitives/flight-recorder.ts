// SPDX-License-Identifier: Apache-2.0
/**
 * FlightRecorder: a per-session circuit breaker against slow-drip semantic
 * exfiltration.
 *
 * A rate limiter (egress-breaker.ts) stops bursts. It does not stop an agent
 * that leaks a secret a few bytes per call, well under every rate limit. The
 * FlightRecorder watches the session as a whole instead:
 *
 *   - cumulative egress bytes inside a sliding window;
 *   - cumulative egress bytes for the whole session;
 *   - the count of high-entropy payloads (Shannon bits/byte over a threshold:
 *     base64, compressed or encrypted blobs, which is how encoded secrets look);
 *   - any egress after the session has read untrusted/external context, when
 *     `blockTaintedEgress` is on.
 *
 * Once tripped, a session stays tripped until `reset` (an operator action).
 * Deterministic: time comes from the injected clock.
 */

import type { ReefOrigin } from "./reef";

export interface FlightRecorderOptions {
	readonly windowMs: number;
	readonly windowByteBudget: number;
	readonly sessionByteBudget: number;
	/** Bits per byte above which a payload counts as high-entropy (max 8). */
	readonly entropyThreshold: number;
	/** High-entropy payloads allowed per session before tripping. */
	readonly highEntropyBudget: number;
	/** Ignore entropy on payloads shorter than this (too short to measure). */
	readonly minEntropySample: number;
	readonly blockTaintedEgress: boolean;
	readonly now?: () => number;
}

export const DEFAULT_FLIGHT_RECORDER: FlightRecorderOptions = {
	windowMs: 60_000,
	windowByteBudget: 64 * 1024,
	sessionByteBudget: 1024 * 1024,
	entropyThreshold: 5.5,
	highEntropyBudget: 8,
	minEntropySample: 64,
	blockTaintedEgress: false,
};

export type FlightTrip = "window_bytes" | "session_bytes" | "entropy_drip" | "tainted_egress";

export type FlightVerdict =
	| { readonly allowed: true; readonly entropy: number; readonly windowBytes: number; readonly sessionBytes: number }
	| { readonly allowed: false; readonly trip: FlightTrip; readonly entropy: number };

export interface FlightSessionSnapshot {
	readonly session: string;
	readonly sessionBytes: number;
	readonly highEntropyCount: number;
	readonly tainted: boolean;
	readonly tripped: FlightTrip | null;
}

interface Session {
	events: { at: number; bytes: number }[];
	total: number;
	highEntropy: number;
	tainted: boolean;
	tripped: FlightTrip | null;
}

/** Shannon entropy in bits per byte (0..8). */
export function shannonEntropy(bytes: Uint8Array): number {
	if (bytes.length === 0) return 0;
	const counts = new Array<number>(256).fill(0);
	for (const b of bytes) counts[b] = (counts[b] ?? 0) + 1;
	let h = 0;
	for (const c of counts) {
		if (c === 0) continue;
		const p = c / bytes.length;
		h -= p * Math.log2(p);
	}
	return h;
}

const enc = new TextEncoder();

export class FlightRecorder {
	readonly #o: Required<FlightRecorderOptions>;
	readonly #sessions = new Map<string, Session>();

	constructor(options: Partial<FlightRecorderOptions> = {}) {
		const o = { ...DEFAULT_FLIGHT_RECORDER, ...options };
		for (const k of ["windowMs", "windowByteBudget", "sessionByteBudget", "entropyThreshold", "minEntropySample"] as const) {
			if (!(Number.isFinite(o[k]) && o[k] > 0)) throw new Error(`flight recorder: ${k} must be > 0`);
		}
		if (!(Number.isInteger(o.highEntropyBudget) && o.highEntropyBudget >= 0)) throw new Error("flight recorder: highEntropyBudget must be a non-negative integer");
		this.#o = { ...o, now: o.now ?? (() => Date.now()) };
	}

	#session(id: string): Session {
		let s = this.#sessions.get(id);
		if (!s) {
			s = { events: [], total: 0, highEntropy: 0, tainted: false, tripped: null };
			this.#sessions.set(id, s);
		}
		return s;
	}

	/** Records that the session read context of this origin. Taint only grows. */
	observeIngress(session: string, origin: ReefOrigin): void {
		if (origin === "untrusted/external") this.#session(session).tainted = true;
	}

	/** Asks to send `payload` out of the session. Counts it when allowed. */
	egress(session: string, payload: Uint8Array | string): FlightVerdict {
		const s = this.#session(session);
		const bytes = typeof payload === "string" ? enc.encode(payload) : payload;
		const entropy = bytes.length >= this.#o.minEntropySample ? shannonEntropy(bytes) : 0;
		if (s.tripped) return { allowed: false, trip: s.tripped, entropy };
		const trip = (t: FlightTrip): FlightVerdict => {
			s.tripped = t;
			return { allowed: false, trip: t, entropy };
		};
		if (this.#o.blockTaintedEgress && s.tainted) return trip("tainted_egress");
		const now = this.#o.now();
		s.events = s.events.filter((e) => now - e.at < this.#o.windowMs);
		const windowBytes = s.events.reduce((n, e) => n + e.bytes, 0) + bytes.length;
		if (windowBytes > this.#o.windowByteBudget) return trip("window_bytes");
		if (s.total + bytes.length > this.#o.sessionByteBudget) return trip("session_bytes");
		if (entropy > this.#o.entropyThreshold && s.highEntropy + 1 > this.#o.highEntropyBudget) return trip("entropy_drip");
		if (entropy > this.#o.entropyThreshold) s.highEntropy += 1;
		s.events.push({ at: now, bytes: bytes.length });
		s.total += bytes.length;
		return { allowed: true, entropy, windowBytes, sessionBytes: s.total };
	}

	reset(session: string): void {
		this.#sessions.delete(session);
	}

	snapshot(): readonly FlightSessionSnapshot[] {
		return [...this.#sessions.entries()]
			.map(([session, s]) => ({ session, sessionBytes: s.total, highEntropyCount: s.highEntropy, tainted: s.tainted, tripped: s.tripped }))
			.sort((a, b) => a.session.localeCompare(b.session));
	}
}
