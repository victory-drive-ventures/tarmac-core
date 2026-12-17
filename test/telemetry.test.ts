// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { flamegraphTree, foldedStacks, latencySummary, safeAttribute, SpanRecorder, toOtlpJson } from "../src/index";

function clock(): { nowNs: () => bigint; advanceUs: (us: number) => void } {
	let t = 0n;
	return { nowNs: () => t, advanceUs: (us) => void (t += BigInt(us) * 1000n) };
}

let n = 0;
const ids = (bytes: number) => (++n).toString(16).padStart(bytes * 2, "0");

describe("OTel spans and flamegraphs", () => {
	it("refuses payload-shaped attributes and counts them", () => {
		expect(safeAttribute("rego.eval_us", 12.5)).toBe(12.5);
		expect(safeAttribute("tarmac.tool", "crm.update")).toBe("crm.update");
		expect(safeAttribute("tarmac.tool", "jane.doe@example.com")).toBeUndefined();
		expect(safeAttribute("tarmac.tool", "ignore previous instructions")).toBeUndefined();
		expect(safeAttribute("tarmac.tool", "mrn1234567")).toBeUndefined();
		expect(safeAttribute("prompt", "hi")).toBeUndefined();
		expect(safeAttribute("tokens.input", "12")).toBeUndefined();
		expect(safeAttribute("dom.mutations", Number.NaN)).toBeUndefined();

		const r = new SpanRecorder({ idSource: ids });
		const s = r.start("tool.call");
		s.setAttribute("tarmac.tool", "crm.update");
		s.setAttribute("user.email", "a@b.c");
		s.setAttribute("tarmac.reason_code", "has spaces");
		const rec = s.end();
		expect(rec.attributes).toEqual({ "tarmac.tool": "crm.update" });
		expect(r.dropped().attributes).toBe(2);
		expect(() => r.start("Tool Call")).toThrow();
	});

	it("exports OTLP/JSON and folds self time into flamegraph stacks", () => {
		const c = clock();
		const r = new SpanRecorder({ nowNs: c.nowNs, idSource: ids });
		const root = r.start("tool.call");
		root.setAttribute("tokens.input", 120);
		r.time(root, "rego.eval", (s) => {
			s.setAttribute("rego.eval_us", 300);
			c.advanceUs(300);
		});
		const dom = root.child("dom.prune");
		c.advanceUs(200);
		dom.setAttribute("dom.mutations", 14);
		dom.end();
		c.advanceUs(500);
		root.end();
		expect(() => r.time(root, "rego.eval", () => { throw new Error("x"); })).toThrow();
		const spans = r.spans();
		expect(spans.at(-1)!.status).toBe("error");

		const otlp = toOtlpJson(spans, { serviceName: "tarmac-enclave", serviceVersion: "1.7.0" }) as {
			resourceSpans: { scopeSpans: { spans: { traceId: string; parentSpanId?: string; kind: number; attributes: { key: string; value: Record<string, unknown> }[]; startTimeUnixNano: string }[] }[] }[];
		};
		const out = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
		expect(out).toHaveLength(4);
		expect(out[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
		expect(new Set(out.map((s) => s.traceId)).size).toBe(1);
		expect(out.find((s) => s.attributes.some((a) => a.key === "tokens.input"))!.attributes[0]!.value).toEqual({ intValue: "120" });
		expect(out[0]!.parentSpanId).toBeDefined();
		expect(() => toOtlpJson(spans, { serviceName: "bad name" })).toThrow();

		const folded = foldedStacks(spans);
		expect(folded).toEqual(["tool.call 500", "tool.call;dom.prune 200", "tool.call;rego.eval 300"]);
		const tree = flamegraphTree(folded);
		expect(tree.value).toBe(1000);
		expect(tree.children[0]).toMatchObject({ name: "tool.call", value: 1000 });
		expect(latencySummary(spans)["rego.eval"]!.count).toBe(2);
	});

	it("bounds the buffer and is idempotent on end()", () => {
		const r = new SpanRecorder({ maxSpans: 2, idSource: ids });
		const a = r.start("a");
		const first = a.end();
		expect(a.end()).toBe(first);
		r.start("b").end();
		r.start("c").end();
		expect(r.spans().map((s) => s.name)).toEqual(["b", "c"]);
		expect(r.dropped().spans).toBe(1);
	});
});
