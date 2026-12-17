// SPDX-License-Identifier: Apache-2.0
/**
 * Stateful egress rate limiting with a per-destination circuit breaker.
 *
 * Each destination (a tool id, an origin, a connector) gets a token bucket
 * and a three-state breaker:
 *
 *   CLOSED     requests spend tokens; `failureThreshold` consecutive
 *              failures, or `burstTrips` rate-limit refusals inside one
 *              cooldown window, open the breaker
 *   OPEN       every request is refused until `cooldownMs` has elapsed
 *   HALF_OPEN  exactly one probe is let through; its success closes the
 *              breaker, its failure re-opens it for another cooldown
 *
 * Deterministic: time comes from an injected clock, never Date.now inside
 * the logic, so audit replays reproduce the same verdicts.
 */

export type BreakerState = "CLOSED" | "OPEN" | "HALF_OPEN";

export interface EgressBreakerOptions {
	/** Bucket size: the largest burst allowed. */
	readonly capacity: number;
	/** Tokens added per second. */
	readonly refillPerSec: number;
	/** Consecutive failures that open the breaker. */
	readonly failureThreshold: number;
	/** Rate-limit refusals within one cooldown window that open the breaker. */
	readonly burstTrips: number;
	readonly cooldownMs: number;
	readonly now?: () => number;
}

export const DEFAULT_EGRESS_BREAKER: EgressBreakerOptions = {
	capacity: 10,
	refillPerSec: 2,
	failureThreshold: 3,
	burstTrips: 5,
	cooldownMs: 30_000,
};

export type EgressVerdict =
	| { readonly allowed: true; readonly state: BreakerState; readonly tokens: number; readonly probe: boolean }
	| { readonly allowed: false; readonly state: BreakerState; readonly reason: "breaker_open" | "rate_limited" | "probe_in_flight"; readonly retryAfterMs: number };

interface Lane {
	tokens: number;
	lastRefill: number;
	state: BreakerState;
	openedAt: number;
	failures: number;
	refusals: number[];
	probeInFlight: boolean;
}

export interface LaneSnapshot {
	readonly destination: string;
	readonly state: BreakerState;
	readonly tokens: number;
	readonly failures: number;
}

export class EgressCircuitBreaker {
	readonly #lanes = new Map<string, Lane>();
	readonly #o: Required<EgressBreakerOptions>;

	constructor(options: Partial<EgressBreakerOptions> = {}) {
		const o = { ...DEFAULT_EGRESS_BREAKER, ...options };
		for (const k of ["capacity", "refillPerSec", "failureThreshold", "burstTrips", "cooldownMs"] as const) {
			if (!(Number.isFinite(o[k]) && o[k] > 0)) throw new Error(`egress breaker: ${k} must be > 0`);
		}
		this.#o = { ...o, now: o.now ?? (() => Date.now()) };
	}

	#lane(destination: string): Lane {
		let lane = this.#lanes.get(destination);
		if (!lane) {
			lane = { tokens: this.#o.capacity, lastRefill: this.#o.now(), state: "CLOSED", openedAt: 0, failures: 0, refusals: [], probeInFlight: false };
			this.#lanes.set(destination, lane);
		}
		return lane;
	}

	#refill(lane: Lane, now: number): void {
		const elapsed = Math.max(0, now - lane.lastRefill) / 1000;
		lane.tokens = Math.min(this.#o.capacity, lane.tokens + elapsed * this.#o.refillPerSec);
		lane.lastRefill = now;
	}

	#open(lane: Lane, now: number): void {
		lane.state = "OPEN";
		lane.openedAt = now;
		lane.probeInFlight = false;
		lane.refusals = [];
	}

	/** Asks to send one request to `destination`. Spends a token when allowed. */
	request(destination: string): EgressVerdict {
		const now = this.#o.now();
		const lane = this.#lane(destination);
		this.#refill(lane, now);
		if (lane.state === "OPEN") {
			const remaining = lane.openedAt + this.#o.cooldownMs - now;
			if (remaining > 0) return { allowed: false, state: "OPEN", reason: "breaker_open", retryAfterMs: remaining };
			lane.state = "HALF_OPEN";
		}
		if (lane.state === "HALF_OPEN") {
			if (lane.probeInFlight) return { allowed: false, state: "HALF_OPEN", reason: "probe_in_flight", retryAfterMs: this.#o.cooldownMs };
			lane.probeInFlight = true;
			return { allowed: true, state: "HALF_OPEN", tokens: lane.tokens, probe: true };
		}
		if (lane.tokens < 1) {
			lane.refusals = lane.refusals.filter((t) => now - t < this.#o.cooldownMs);
			lane.refusals.push(now);
			if (lane.refusals.length >= this.#o.burstTrips) {
				this.#open(lane, now);
				return { allowed: false, state: "OPEN", reason: "breaker_open", retryAfterMs: this.#o.cooldownMs };
			}
			return { allowed: false, state: "CLOSED", reason: "rate_limited", retryAfterMs: Math.ceil(((1 - lane.tokens) / this.#o.refillPerSec) * 1000) };
		}
		lane.tokens -= 1;
		return { allowed: true, state: "CLOSED", tokens: lane.tokens, probe: false };
	}

	/** Reports how an allowed request ended. */
	record(destination: string, success: boolean): BreakerState {
		const now = this.#o.now();
		const lane = this.#lane(destination);
		if (lane.state === "HALF_OPEN") {
			lane.probeInFlight = false;
			if (success) {
				lane.state = "CLOSED";
				lane.failures = 0;
			} else this.#open(lane, now);
			return lane.state;
		}
		if (success) lane.failures = 0;
		else if (++lane.failures >= this.#o.failureThreshold) this.#open(lane, now);
		return lane.state;
	}

	snapshot(): readonly LaneSnapshot[] {
		return [...this.#lanes.entries()]
			.map(([destination, l]) => ({ destination, state: l.state, tokens: Math.floor(l.tokens * 100) / 100, failures: l.failures }))
			.sort((a, b) => a.destination.localeCompare(b.destination));
	}
}
