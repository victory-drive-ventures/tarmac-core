// SPDX-License-Identifier: Apache-2.0
/**
 * hangar / replayer: deterministic event-history replay and checkpoint
 * resume for multi-step agent sessions, over a signed cove ledger in OPFS.
 *
 * Each step of a session is recorded twice in the ledger:
 *
 *   session.step.scheduled  {session_id, step_index, step_key, tool, args_sha256, mutating}
 *   session.step.completed  {session_id, step_index, step_key, result, result_sha256}
 *
 * step_key = SHA-256(canonical({v: 1, session_id, step_index, tool, args})),
 * the same deterministic key a PEP uses for per-step idempotency.
 *
 * After a pause, crash or tab close, `OpfsEventHistoryReplayer.open` verifies
 * the whole chain (a forked or tampered history is refused) and rebuilds the
 * session. `step()` then:
 *
 *   - returns the recorded result of a completed step without running it
 *     again (no repeated model call, tool call or human approval);
 *   - throws NonDeterminismError when the code asks for a different step at a
 *     recorded index (the run is no longer the one in the history);
 *   - refuses to re-run an "in-doubt" step (scheduled, never completed) that
 *     mutates external state, unless the caller supplies a resolution;
 *   - records and runs anything new.
 *
 * Continue-As-New: `checkpoint()` seals the carried state's digest and starts
 * a new epoch whose step indices restart at 0. No clock or randomness here;
 * the ledger's own timestamps are the only time in the history.
 */

import { canonicalStringify, sha256Hex } from "../../crypto";
import type { ReefOrigin } from "../../primitives/reef";
import { verifyCoveEntries, type CoveEntry, type CoveLedger } from "../cove/ledger";

export const REPLAY_FORMAT = "tarmac.event-history/v1";

export type StepKind = "tool" | "model" | "approval";

export interface RecordedStep {
	readonly epoch: number;
	readonly stepIndex: number;
	readonly stepKey: string;
	readonly tool: string;
	readonly kind: StepKind;
	readonly mutating: boolean;
	readonly argsSha256: string;
	readonly completed: boolean;
	readonly result?: unknown;
	readonly resultSha256?: string;
	readonly scheduledSeq: number;
	readonly completedSeq?: number;
}

export interface SessionHistory {
	readonly format: typeof REPLAY_FORMAT;
	readonly sessionId: string;
	readonly epoch: number;
	readonly carriedStateSha256: string | null;
	/** Steps of the current epoch, by index. */
	readonly steps: readonly RecordedStep[];
	/** First index with no completed record in the current epoch. */
	readonly resumeAt: number;
	readonly inDoubt: readonly RecordedStep[];
	readonly ledgerHead: string;
}

export class NonDeterminismError extends Error {
	readonly stepIndex: number;
	readonly recorded: string;
	readonly requested: string;
	constructor(stepIndex: number, recorded: string, requested: string) {
		super(`step ${stepIndex}: history recorded ${recorded.slice(0, 12)}, code requested ${requested.slice(0, 12)}; the run diverged from its history`);
		this.name = "NonDeterminismError";
		this.stepIndex = stepIndex;
		this.recorded = recorded;
		this.requested = requested;
	}
}

export class InDoubtStepError extends Error {
	readonly step: RecordedStep;
	constructor(step: RecordedStep) {
		super(`step ${step.stepIndex} (${step.tool}) was scheduled but never completed and mutates external state; resolve it before resuming`);
		this.name = "InDoubtStepError";
		this.step = step;
	}
}

/** The deterministic per-step key (identical to a PEP's idempotency key). */
export async function stepKey(sessionId: string, stepIndex: number, tool: string, args: unknown): Promise<string> {
	if (!sessionId || !Number.isInteger(stepIndex) || stepIndex < 0 || !tool) throw new Error("stepKey: session, non-negative integer step and tool are required");
	return sha256Hex(canonicalStringify({ v: 1, session_id: sessionId, step_index: stepIndex, tool, args: args ?? null }));
}

interface ScheduledBody {
	session_id: string;
	epoch: number;
	step_index: number;
	step_key: string;
	tool: string;
	kind: StepKind;
	mutating: boolean;
	args_sha256: string;
}
interface CompletedBody {
	session_id: string;
	epoch: number;
	step_index: number;
	step_key: string;
	result: unknown;
	result_sha256: string;
}
interface CheckpointBody {
	session_id: string;
	from_epoch: number;
	to_epoch: number;
	carried_state_sha256: string;
}

/** Rebuilds one session's history from verified entries (pure; used by open()). */
export async function rebuildSession(entries: readonly CoveEntry[], sessionId: string): Promise<SessionHistory> {
	const check = await verifyCoveEntries(entries);
	if (!check.ok) throw new Error(`event history refused: entry ${check.at}: ${check.reason}`);
	let epoch = 0;
	let carried: string | null = null;
	let steps = new Map<number, RecordedStep>();
	for (const e of entries) {
		const b = e.body as { session_id?: unknown };
		if (!b || b.session_id !== sessionId) continue;
		if (e.kind === "session.checkpoint") {
			const c = e.body as CheckpointBody;
			if (c.from_epoch !== epoch || c.to_epoch !== epoch + 1) throw new Error(`event history refused: checkpoint at seq ${e.seq} does not advance epoch ${epoch}`);
			epoch = c.to_epoch;
			carried = c.carried_state_sha256;
			steps = new Map();
		} else if (e.kind === "session.step.scheduled") {
			const s = e.body as ScheduledBody;
			if (s.epoch !== epoch) throw new Error(`event history refused: step at seq ${e.seq} is from epoch ${s.epoch}, history is at ${epoch}`);
			if (steps.has(s.step_index)) throw new Error(`event history refused: step ${s.step_index} scheduled twice`);
			if (s.step_index !== steps.size) throw new Error(`event history refused: step ${s.step_index} skips ahead of ${steps.size}`);
			steps.set(s.step_index, { epoch, stepIndex: s.step_index, stepKey: s.step_key, tool: s.tool, kind: s.kind, mutating: s.mutating, argsSha256: s.args_sha256, completed: false, scheduledSeq: e.seq });
		} else if (e.kind === "session.step.completed") {
			const c = e.body as CompletedBody;
			const s = steps.get(c.step_index);
			if (!s || s.stepKey !== c.step_key || c.epoch !== epoch) throw new Error(`event history refused: completion at seq ${e.seq} matches no scheduled step`);
			if (s.completed) throw new Error(`event history refused: step ${c.step_index} completed twice`);
			if ((await sha256Hex(canonicalStringify(c.result ?? null))) !== c.result_sha256) throw new Error(`event history refused: result digest mismatch at seq ${e.seq}`);
			steps.set(c.step_index, { ...s, completed: true, result: c.result, resultSha256: c.result_sha256, completedSeq: e.seq });
		}
	}
	const ordered = [...steps.values()].sort((a, b) => a.stepIndex - b.stepIndex);
	const firstOpen = ordered.find((s) => !s.completed);
	return {
		format: REPLAY_FORMAT,
		sessionId,
		epoch,
		carriedStateSha256: carried,
		steps: ordered,
		resumeAt: firstOpen ? firstOpen.stepIndex : ordered.length,
		inDoubt: ordered.filter((s) => !s.completed),
		ledgerHead: check.head,
	};
}

export interface StepOptions {
	readonly kind?: StepKind;
	/** Does this step change state outside the session? Defaults to true for tools. */
	readonly mutating?: boolean;
	readonly taint?: ReefOrigin;
	/**
	 * For an in-doubt step: "retry" re-runs it (only safe when the tool itself
	 * is idempotent on this key), "result" supplies the outcome the operator
	 * confirmed out of band. Without it, a mutating in-doubt step throws.
	 */
	readonly resolveInDoubt?: { readonly kind: "retry" } | { readonly kind: "result"; readonly value: unknown };
}

export interface StepOutcome<T> {
	readonly result: T;
	readonly replayed: boolean;
	readonly stepIndex: number;
	readonly stepKey: string;
}

export class OpfsEventHistoryReplayer {
	#next = 0;
	#history: SessionHistory;
	readonly #ledger: CoveLedger;
	readonly #sessionId: string;

	private constructor(ledger: CoveLedger, sessionId: string, history: SessionHistory) {
		this.#ledger = ledger;
		this.#sessionId = sessionId;
		this.#history = history;
	}

	/** Verifies the ledger's chain and rebuilds the session; the ledger must already be open. */
	static async open(ledger: CoveLedger, sessionId: string): Promise<OpfsEventHistoryReplayer> {
		return new OpfsEventHistoryReplayer(ledger, sessionId, await rebuildSession(ledger.entries(), sessionId));
	}

	get history(): SessionHistory {
		return this.#history;
	}

	get epoch(): number {
		return this.#history.epoch;
	}

	/** Index the next step() call will take. */
	get nextIndex(): number {
		return this.#next;
	}

	async step<T>(tool: string, args: unknown, run: () => Promise<T>, opts: StepOptions = {}): Promise<StepOutcome<T>> {
		const index = this.#next;
		const key = await stepKey(this.#sessionId, index, tool, args);
		const recorded = this.#history.steps[index];
		const kind = opts.kind ?? "tool";
		const mutating = opts.mutating ?? kind === "tool";
		const taint = opts.taint ?? "trusted/internal";
		if (recorded) {
			if (recorded.stepKey !== key) throw new NonDeterminismError(index, recorded.stepKey, key);
			if (recorded.completed) {
				this.#next = index + 1;
				return { result: recorded.result as T, replayed: true, stepIndex: index, stepKey: key };
			}
			// In doubt: scheduled, never completed.
			if (recorded.mutating && !opts.resolveInDoubt) throw new InDoubtStepError(recorded);
			const value = opts.resolveInDoubt?.kind === "result" ? (opts.resolveInDoubt.value as T) : await run();
			await this.#complete(index, key, value, taint);
			this.#next = index + 1;
			return { result: value, replayed: false, stepIndex: index, stepKey: key };
		}
		if (index !== this.#history.steps.length) throw new Error(`step ${index} would skip ahead of the history`);
		const scheduled: ScheduledBody = { session_id: this.#sessionId, epoch: this.#history.epoch, step_index: index, step_key: key, tool, kind, mutating, args_sha256: await sha256Hex(canonicalStringify(args ?? null)) };
		const se = await this.#ledger.append("session.step.scheduled", scheduled, taint);
		this.#history = { ...this.#history, steps: [...this.#history.steps, { epoch: scheduled.epoch, stepIndex: index, stepKey: key, tool, kind, mutating, argsSha256: scheduled.args_sha256, completed: false, scheduledSeq: se.seq }] };
		const value = await run();
		await this.#complete(index, key, value, taint);
		this.#next = index + 1;
		return { result: value, replayed: false, stepIndex: index, stepKey: key };
	}

	async #complete(index: number, key: string, value: unknown, taint: ReefOrigin): Promise<void> {
		const body: CompletedBody = { session_id: this.#sessionId, epoch: this.#history.epoch, step_index: index, step_key: key, result: value ?? null, result_sha256: await sha256Hex(canonicalStringify(value ?? null)) };
		const ce = await this.#ledger.append("session.step.completed", body, taint);
		const steps = [...this.#history.steps];
		steps[index] = { ...steps[index]!, completed: true, result: body.result, resultSha256: body.result_sha256, completedSeq: ce.seq };
		this.#history = { ...this.#history, steps, resumeAt: steps.findIndex((s) => !s.completed) === -1 ? steps.length : steps.findIndex((s) => !s.completed), inDoubt: steps.filter((s) => !s.completed), ledgerHead: ce.hash };
	}

	/**
	 * Continue-As-New: every step of the epoch must be complete. Seals the
	 * carried state's digest; the new epoch's steps start at index 0.
	 */
	async checkpoint(carriedState: unknown): Promise<{ readonly epoch: number; readonly carriedStateSha256: string; readonly seq: number }> {
		if (this.#history.steps.some((s) => !s.completed)) throw new Error("checkpoint: the epoch still has in-doubt steps");
		if (this.#next !== this.#history.steps.length) throw new Error("checkpoint: replay has not caught up with the history");
		const carried = await sha256Hex(canonicalStringify(carriedState ?? null));
		const body: CheckpointBody = { session_id: this.#sessionId, from_epoch: this.#history.epoch, to_epoch: this.#history.epoch + 1, carried_state_sha256: carried };
		const e = await this.#ledger.append("session.checkpoint", body, "trusted/internal");
		this.#history = { ...this.#history, epoch: body.to_epoch, carriedStateSha256: carried, steps: [], resumeAt: 0, inDoubt: [], ledgerHead: e.hash };
		this.#next = 0;
		return { epoch: body.to_epoch, carriedStateSha256: carried, seq: e.seq };
	}
}
