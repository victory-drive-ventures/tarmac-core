// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { analyzeImpact, buildDependencyGraph, DuckDbBlastRadiusEngine, extractImports, JsBlastRadiusEngine, type SourceFile } from "../src/index";
import { openNodeDuckDb, type NodeDuckDb } from "../src/duckdb-node";

const repo: SourceFile[] = [
	{ path: "src/util/format.ts", source: `export const money = (n: number) => n.toFixed(2);` },
	{ path: "src/util/date.ts", source: `// shared clock helpers\nexport const today = () => 0;` },
	{ path: "src/billing/charge.ts", source: `import { money } from "../util/format.js";\nexport function charge() { return money(1); }` },
	{ path: "src/billing/index.ts", source: `export * from "./charge";` },
	{ path: "src/ehr/patient.ts", source: `/* @compliance HIPAA */\nimport { today } from "../util/date";\nexport const admit = () => today();` },
	{ path: "src/ui/report.ts", source: `import "../billing";\nconst lazy = () => import("../ehr/patient.ts");\nimport React from "react";\nimport { x } from "@scope/pkg/sub";` },
	{ path: "src/cycle/a.ts", source: `import { b } from "./b"; export const a = 1;` },
	{ path: "src/cycle/b.ts", source: `import { a } from "./a"; import "../util/date"; export const b = 2;` },
	{ path: "src/defense/fire-control.ts", source: `// @compliance ITAR, CUI\nconst cfg = require("./config");` },
	{ path: "src/defense/config.ts", source: `export const c = { url: "https://example.org/import 'nope'" };` },
	{ path: "src/orphan.ts", source: `import { gone } from "./missing";` },
];
const rules = [{ marking: "PCI" as const, pathPrefix: "src/billing/" }];

describe("extractImports", () => {
	it("finds static, re-export, side-effect, dynamic and require specifiers, not strings or comments", () => {
		const src = `
			// import { fake } from "./commented";
			/* export * from "./block" */
			import a, { b } from "./a";
			import * as ns from './ns';
			import type { T } from "./types";
			export { c } from "./c";
			export * from "./star";
			import "./side-effect";
			const d = await import("./dynamic");
			const e = require('./req');
			const s = "import x from './not-a-spec'";
			const t = \`import y from "./template"\`;
			obj.import("./method-not-module");
		`;
		expect([...extractImports(src).specifiers].sort()).toEqual(["./a", "./c", "./dynamic", "./ns", "./req", "./side-effect", "./star", "./types"]);
	});

	it("reads inline @compliance markings, ignoring unknown ones", () => {
		expect(extractImports("// @compliance PCI, ITAR, SECRET\nexport {}").inlineMarkings).toEqual(["ITAR", "PCI"]);
	});
});

describe("buildDependencyGraph", () => {
	it("resolves relative imports (TS .js mapping, index files), tags by rule and inline", async () => {
		const g = await buildDependencyGraph(repo, rules, "rev-1");
		const e = (s: string, d: string) => g.edges.some((x) => x.src === s && x.dst === d);
		expect(e("src/billing/charge.ts", "src/util/format.ts")).toBe(true);
		expect(e("src/billing/index.ts", "src/billing/charge.ts")).toBe(true);
		expect(e("src/ui/report.ts", "src/billing/index.ts")).toBe(true);
		expect(e("src/ui/report.ts", "src/ehr/patient.ts")).toBe(true);
		expect(e("src/defense/fire-control.ts", "src/defense/config.ts")).toBe(true);
		expect(g.external).toEqual(["@scope/pkg", "react"]);
		expect(g.unresolved).toEqual([{ from: "src/orphan.ts", specifier: "./missing" }]);
		expect(g.compliance_tags.map((t) => `${t.node}:${t.marking}:${t.source}`)).toEqual([
			"src/billing/charge.ts:PCI:rule",
			"src/billing/index.ts:PCI:rule",
			"src/defense/fire-control.ts:CUI:inline",
			"src/defense/fire-control.ts:ITAR:inline",
			"src/ehr/patient.ts:HIPAA:inline",
		]);
		expect(g.graph_sha256).toMatch(/^[0-9a-f]{64}$/);
		expect((await buildDependencyGraph([...repo].reverse(), rules, "rev-1")).graph_sha256).toBe(g.graph_sha256);
	});
});

describe("blast radius engines", () => {
	let db: NodeDuckDb;
	beforeAll(async () => {
		db = await openNodeDuckDb();
	}, 60_000);
	afterAll(() => db?.close());

	it("runs on DuckDB-WASM", () => {
		expect(db.version).toMatch(/^v\d+\.\d+/);
	});

	it("editing a shared util reaches PCI through billing, with the shortest path", async () => {
		const g = await buildDependencyGraph(repo, rules, "rev-1");
		const duck = new DuckDbBlastRadiusEngine(db);
		await duck.load(g);
		const r = await analyzeImpact(duck, g, ["src/util/format.ts"], "duckdb");
		expect(r.impacted_markings).toEqual(["PCI"]);
		expect(r.paths.find((p) => p.to === "src/billing/charge.ts")?.hops).toEqual(["src/util/format.ts", "src/billing/charge.ts"]);
		expect(r.affected).toEqual(["src/billing/charge.ts", "src/billing/index.ts", "src/ui/report.ts", "src/util/format.ts"]);
		expect(await duck.markings(["src/util/format.ts"])).toEqual(["PCI"]);
	});

	it("handles import cycles and reaches HIPAA from the date helper", async () => {
		const g = await buildDependencyGraph(repo, rules, "rev-1");
		const duck = new DuckDbBlastRadiusEngine(db);
		await duck.load(g);
		const r = await analyzeImpact(duck, g, ["src/cycle/a.ts"], "duckdb");
		expect(r.affected).toEqual(["src/cycle/a.ts", "src/cycle/b.ts"]);
		expect(r.impacted_markings).toEqual([]);
		const d = await analyzeImpact(duck, g, ["src/util/date.ts"], "duckdb");
		expect(d.impacted_markings).toEqual(["HIPAA"]);
		expect(d.affected).toContain("src/cycle/a.ts");
	});

	it("editing a config imported by ITAR code reports ITAR and CUI", async () => {
		const g = await buildDependencyGraph(repo, rules, "rev-1");
		const duck = new DuckDbBlastRadiusEngine(db);
		await duck.load(g);
		expect((await analyzeImpact(duck, g, ["src/defense/config.ts"], "duckdb")).impacted_markings).toEqual(["CUI", "ITAR"]);
	});

	it("DuckDB and the JS reference agree on a 3,000-file random graph, in milliseconds", async () => {
		let seed = 42;
		const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
		const files: SourceFile[] = [];
		const N = 3000;
		for (let i = 0; i < N; i++) {
			const deps = Array.from({ length: 1 + Math.floor(rnd() * 4) }, () => Math.floor(rnd() * N)).filter((d) => d !== i);
			const mark = rnd() < 0.01 ? "// @compliance PCI\n" : rnd() < 0.005 ? "// @compliance CUI\n" : "";
			files.push({ path: `m/f${i}.ts`, source: mark + deps.map((d) => `import "./f${d}";`).join("\n") });
		}
		const g = await buildDependencyGraph(files, [], "rev-x");
		const duck = new DuckDbBlastRadiusEngine(db);
		const t0 = performance.now();
		await duck.load(g);
		const loadMs = performance.now() - t0;
		const js = new JsBlastRadiusEngine();
		js.load(g);
		const times: number[] = [];
		for (const start of ["m/f0.ts", "m/f17.ts", "m/f2999.ts", "m/f1500.ts"]) {
			const t = performance.now();
			const a = await duck.affected([start]);
			times.push(performance.now() - t);
			expect([...a].sort()).toEqual([...js.affected([start])].sort());
		}
		times.sort((a, b) => a - b);
		console.log(`blast-radius: ${g.nodes.length} nodes, ${g.edges.length} edges, load ${loadMs.toFixed(0)} ms, median query ${times[1]!.toFixed(1)} ms`);
		expect(times[1]!).toBeLessThan(1000);
	}, 120_000);

	it("analyzes this repository's own source", async () => {
		const root = join(__dirname, "..", "..", "..");
		const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : /\.ts$/.test(e.name) ? [join(d, e.name)] : []));
		const files = walk(join(root, "src")).map((p) => ({ path: relative(root, p).replace(/\\/g, "/"), source: readFileSync(p, "utf8") }));
		const g = await buildDependencyGraph(files, [{ marking: "CUI", pathPrefix: "src/primitives/" }], "HEAD");
		expect(g.unresolved).toEqual([]);
		const duck = new DuckDbBlastRadiusEngine(db);
		await duck.load(g);
		const r = await analyzeImpact(duck, g, ["src/crypto.ts"], "duckdb");
		expect(r.affected.length).toBeGreaterThan(10);
		expect(r.impacted_markings).toEqual(["CUI"]);
		expect(r.paths.every((p) => p.hops[0] === "src/crypto.ts")).toBe(true);
	}, 60_000);
});
