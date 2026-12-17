// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { withIsolation } from "../src/isolation/edge";
import { isolationHeadersFor, renderHeadersFile } from "../src/index";

describe("isolation headers", () => {
	it("isolates host paths with CORP same-origin", () => {
		const h = isolationHeadersFor("/enclave", { csp: true });
		expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
		expect(h["Cross-Origin-Embedder-Policy"]).toBe("require-corp");
		expect(h["Cross-Origin-Resource-Policy"]).toBe("same-origin");
		expect(h["Content-Security-Policy"]).toContain("'wasm-unsafe-eval'");
		expect(h["Content-Security-Policy"]).not.toMatch(/(?<!wasm-)'unsafe-eval'/);
	});

	it("serves guest assets CORP cross-origin and CSP-sandboxed", () => {
		const h = isolationHeadersFor("/guest/frame.html", { csp: true });
		expect(h["Cross-Origin-Resource-Policy"]).toBe("cross-origin");
		expect(h["Cross-Origin-Embedder-Policy"]).toBe("require-corp");
		expect(h["Content-Security-Policy"]).toContain("sandbox allow-scripts");
		expect(h["Content-Security-Policy"]).not.toContain("allow-same-origin");
	});

	it("omits CSP when asked (Vite dev server)", () => {
		expect(isolationHeadersFor("/", { csp: false })).not.toHaveProperty("Content-Security-Policy");
	});

	it("renders a _headers file", () => {
		const file = renderHeadersFile();
		expect(file).toMatch(/^\/\*\n {2}Cross-Origin-Opener-Policy: same-origin/m);
		expect(file).toContain("/guest/*");
	});

	it("edge middleware stamps headers onto upstream responses", async () => {
		const handler = withIsolation(() => new Response("ok", { headers: { "Content-Type": "text/plain" } }));
		const res = await handler(new Request("https://edge.example/enclave"), {});
		expect(res.headers.get("Cross-Origin-Embedder-Policy")).toBe("require-corp");
		expect(res.headers.get("Content-Type")).toBe("text/plain");
		expect(await res.text()).toBe("ok");
	});
});
