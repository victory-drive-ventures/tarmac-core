// SPDX-License-Identifier: Apache-2.0
/**
 * OpenTelemetry-compatible spans and latency flamegraphs for in-tab telemetry.
 *
 * Spans time what the enclave does (Rego evaluation, DOM mutation bursts,
 * token burn) without carrying payloads. Attributes are allowlisted by key and
 * type-checked by value; anything else is dropped and counted, never stored.
 * Free-form strings are refused outright: values are numbers, booleans or
 * short identifiers from a fixed alphabet, so a prompt, an email address or a
 * record id cannot ride along in an attribute.
 *
 * Export is OTLP/JSON (ExportTraceServiceRequest). Nothing here sends it: the
 * host decides where, if anywhere, the batch goes.
 */

export type SpanKind = "internal" | "client" | "producer";
export type SpanStatus = "unset" | "ok" | "error";
export type AttrValue = number | boolean | string;

/** Attribute keys a span may carry, with the value type each accepts. */
export const SPAN_ATTRIBUTE_ALLOWLIST: Readonly<Record<string, "number" | "boolean" | "id">> = {
	"tarmac.decision": "id",
	"tarmac.reason_code": "id",
	"tarmac.blast_radius": "id",
	"tarmac.tool": "id",
	"tarmac.entrypoint": "id",
	"tarmac.surface": "id",
	"rego.eval_us": "number",
	"rego.cache_hit": "boolean",
	"dom.mutations": "number",
	"dom.mutation_rate_hz": "number",
	"dom.nodes_pruned": "number",
	"tokens.input": "number",
	"tokens.output": "number",
	"tokens.local": "number",
	"tokens.remote": "number",
	"bytes.in": "number",
	"bytes.out": "number",
	"taint.markings": "number",
	"receipt.sealed": "boolean",
};

/** Identifier alphabet: no spaces, no '@', at most 64 chars, and not a long digit run. */
const ID_RE = /^[A-Za-z][A-Za-z0-9_.:\/-]{0,63}$/;
const DIGIT_RUN = /\d{7,}/;

export function safeAttribute(key: string, value: unknown): AttrValue | undefined {
	const kind = SPAN_ATTRIBUTE_ALLOWLIST[key];
	if (kind === "number") return typeof value === "number" && Number.isFinite(value) ? value : undefined;
	if (kind === "boolean") return typeof value === "boolean" ? value : undefined;
	if (kind === "id") return typeof value === "string" && ID_RE.test(value) && !DIGIT_RUN.test(value) ? value : undefined;
	return undefined;
}

export interface SpanRecord {
	readonly traceId: string;
	readonly spanId: string;
	readonly parentSpanId: string | null;
	readonly name: string;
	readonly kind: SpanKind;
	readonly startNs: bigint;
	readonly endNs: bigint;
	readonly attributes: Readonly<Record<string, AttrValue>>;
	readonly status: SpanStatus;
}

export interface SpanHandle {
	readonly spanId: string;
	setAttribute(key: string, value: unknown): void;
	child(name: string, kind?: SpanKind): SpanHandle;
	end(status?: SpanStatus): SpanRecord;
}

const SPAN_NAME_RE = /^[a-z][a-z0-9_.:-]{0,63}$/;

function hex(bytes: number): string {
	const b = crypto.getRandomValues(new Uint8Array(bytes));
	return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export interface SpanRecorderOptions {
	/** Monotonic clock in nanoseconds; defaults to performance.now(). */
	readonly nowNs?: () => bigint;
	/** Bounded buffer: oldest spans are dropped first. */
	readonly maxSpans?: number;
	readonly idSource?: (bytes: number) => string;
}

/** Records spans for one trace at a time; bounded and payload-free. */
export class SpanRecorder {
	readonly #spans: SpanRecord[] = [];
	readonly #nowNs: () => bigint;
	readonly #max: number;
	readonly #id: (bytes: number) => string;
	#dropped = { attributes: 0, spans: 0 };

	constructor(options: SpanRecorderOptions = {}) {
		this.#nowNs = options.nowNs ?? (() => BigInt(Math.round(performance.now() * 1e6)));
		this.#max = options.maxSpans ?? 4096;
		this.#id = options.idSource ?? hex;
	}

	/** Starts a root span in a new trace. */
	start(name: string, kind: SpanKind = "internal"): SpanHandle {
		return this.#open(this.#id(16), null, name, kind);
	}

	/** Wraps a synchronous unit of work, ending the span even when it throws. */
	time<T>(parent: SpanHandle | null, name: string, fn: (span: SpanHandle) => T): T {
		const span = parent ? parent.child(name) : this.start(name);
		try {
			const out = fn(span);
			span.end("ok");
			return out;
		} catch (e) {
			span.end("error");
			throw e;
		}
	}

	spans(): readonly SpanRecord[] {
		return [...this.#spans];
	}

	dropped(): { attributes: number; spans: number } {
		return { ...this.#dropped };
	}

	#open(traceId: string, parentSpanId: string | null, name: string, kind: SpanKind): SpanHandle {
		if (!SPAN_NAME_RE.test(name)) throw new Error(`otel: span name must be a lowercase identifier, got ${JSON.stringify(name).slice(0, 40)}`);
		const spanId = this.#id(8);
		const startNs = this.#nowNs();
		const attributes: Record<string, AttrValue> = {};
		let ended: SpanRecord | null = null;
		const handle: SpanHandle = {
			spanId,
			setAttribute: (key, value) => {
				if (ended) return;
				const v = safeAttribute(key, value);
				if (v === undefined) this.#dropped.attributes++;
				else attributes[key] = v;
			},
			child: (childName, childKind = "internal") => this.#open(traceId, spanId, childName, childKind),
			end: (status = "ok") => {
				if (ended) return ended;
				const endNs = this.#nowNs();
				ended = { traceId, spanId, parentSpanId, name, kind, startNs, endNs: endNs < startNs ? startNs : endNs, attributes: { ...attributes }, status };
				this.#spans.push(ended);
				while (this.#spans.length > this.#max) {
					this.#spans.shift();
					this.#dropped.spans++;
				}
				return ended;
			},
		};
		return handle;
	}
}

// ---------------------------------------------------------------- OTLP/JSON

const KIND_CODE: Record<SpanKind, number> = { internal: 1, client: 3, producer: 4 };
const STATUS_CODE: Record<SpanStatus, number> = { unset: 0, ok: 1, error: 2 };

function otlpValue(v: AttrValue): Record<string, unknown> {
	if (typeof v === "boolean") return { boolValue: v };
	if (typeof v === "number") return Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v };
	return { stringValue: v };
}

/** OTLP/JSON ExportTraceServiceRequest for a batch of spans. */
export function toOtlpJson(spans: readonly SpanRecord[], resource: { serviceName: string; serviceVersion?: string }): unknown {
	if (!ID_RE.test(resource.serviceName)) throw new Error("otel: service name must be an identifier");
	const resAttrs: [string, AttrValue][] = [["service.name", resource.serviceName]];
	if (resource.serviceVersion) resAttrs.push(["service.version", resource.serviceVersion]);
	return {
		resourceSpans: [
			{
				resource: { attributes: resAttrs.map(([key, v]) => ({ key, value: otlpValue(v) })) },
				scopeSpans: [
					{
						scope: { name: "@airlock/tarmac/telemetry" },
						spans: spans.map((s) => ({
							traceId: s.traceId,
							spanId: s.spanId,
							...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
							name: s.name,
							kind: KIND_CODE[s.kind],
							startTimeUnixNano: s.startNs.toString(),
							endTimeUnixNano: s.endNs.toString(),
							attributes: Object.entries(s.attributes)
								.sort(([a], [b]) => (a < b ? -1 : 1))
								.map(([key, v]) => ({ key, value: otlpValue(v) })),
							status: { code: STATUS_CODE[s.status] },
						})),
					},
				],
			},
		],
	};
}

// ---------------------------------------------------------------- flamegraphs

/**
 * Folded stacks (`root;child;leaf <self-time>`), the input format of common
 * flamegraph renderers. Self time is the span's duration minus its children's,
 * in microseconds; identical stacks are summed and the output is sorted.
 */
export function foldedStacks(spans: readonly SpanRecord[]): string[] {
	const byId = new Map(spans.map((s) => [s.spanId, s]));
	const childTotal = new Map<string, bigint>();
	for (const s of spans) {
		if (s.parentSpanId && byId.has(s.parentSpanId)) childTotal.set(s.parentSpanId, (childTotal.get(s.parentSpanId) ?? 0n) + (s.endNs - s.startNs));
	}
	const sums = new Map<string, bigint>();
	for (const s of spans) {
		const names: string[] = [];
		const seen = new Set<string>();
		for (let cur: SpanRecord | undefined = s; cur && !seen.has(cur.spanId); cur = cur.parentSpanId ? byId.get(cur.parentSpanId) : undefined) {
			seen.add(cur.spanId);
			names.unshift(cur.name);
		}
		const self = s.endNs - s.startNs - (childTotal.get(s.spanId) ?? 0n);
		const key = names.join(";");
		sums.set(key, (sums.get(key) ?? 0n) + (self > 0n ? self : 0n));
	}
	return [...sums.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, ns]) => `${k} ${ns / 1000n}`);
}

export interface FlameNode {
	readonly name: string;
	/** Total microseconds in this frame, children included. */
	readonly value: number;
	readonly children: FlameNode[];
}

/** A nested tree (d3-flamegraph shape) built from folded stacks. */
export function flamegraphTree(folded: readonly string[], rootName = "all"): FlameNode {
	type M = { name: string; value: number; children: Map<string, M> };
	const root: M = { name: rootName, value: 0, children: new Map() };
	for (const line of folded) {
		const at = line.lastIndexOf(" ");
		const us = Number(line.slice(at + 1));
		if (at < 0 || !Number.isFinite(us)) continue;
		let node = root;
		node.value += us;
		for (const frame of line.slice(0, at).split(";")) {
			let next = node.children.get(frame);
			if (!next) node.children.set(frame, (next = { name: frame, value: 0, children: new Map() }));
			next.value += us;
			node = next;
		}
	}
	const freeze = (m: M): FlameNode => ({ name: m.name, value: m.value, children: [...m.children.values()].map(freeze) });
	return freeze(root);
}

/** p50/p95/p99 duration in microseconds per span name. */
export function latencySummary(spans: readonly SpanRecord[]): Record<string, { count: number; p50: number; p95: number; p99: number }> {
	const by = new Map<string, number[]>();
	for (const s of spans) {
		const arr = by.get(s.name) ?? [];
		arr.push(Number((s.endNs - s.startNs) / 1000n));
		by.set(s.name, arr);
	}
	const q = (xs: number[], p: number) => xs[Math.min(xs.length - 1, Math.ceil(p * xs.length) - 1)]!;
	const out: Record<string, { count: number; p50: number; p95: number; p99: number }> = {};
	for (const [name, xs] of [...by.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
		xs.sort((a, b) => a - b);
		out[name] = { count: xs.length, p50: q(xs, 0.5), p95: q(xs, 0.95), p99: q(xs, 0.99) };
	}
	return out;
}
