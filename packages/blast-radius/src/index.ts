// SPDX-License-Identifier: Apache-2.0
/**
 * Static dependency graph + transitive compliance blast radius.
 *
 *   extractImports(source)     dependency-free lexer: import / export-from /
 *                              import() / require() specifiers and inline
 *                              `@compliance PCI, HIPAA` annotations
 *   buildDependencyGraph()     nodes, edges (importer -> imported) and
 *                              compliance_tags, content-addressed (graph_sha256)
 *   DuckDbBlastRadiusEngine    reverse transitive closure as a recursive CTE in
 *                              DuckDB-WASM (host supplies the connection)
 *   JsBlastRadiusEngine        the same closure by breadth-first search
 *                              (reference engine; parity-tested)
 *
 * Editing a file affects every file that transitively imports it. The report
 * lists each restricted marking reached and the shortest import path to it,
 * in the shape a transitive-impact policy gate consumes. Zero-compute: no
 * network, no model, no process spawning; the host reads files.
 */

import { canonicalStringify, sha256Hex } from "../../../src/crypto";

export const COMPLIANCE_MARKINGS = ["PCI", "HIPAA", "PHI", "CUI", "ITAR", "USML", "EAR"] as const;
export type ComplianceMarking = (typeof COMPLIANCE_MARKINGS)[number];
const MARKING_SET = new Set<string>(COMPLIANCE_MARKINGS);

// ------------------------------------------------------------------ extraction

export interface ExtractedFile {
	readonly specifiers: readonly string[];
	readonly inlineMarkings: readonly ComplianceMarking[];
}

type Tok = { t: "id" | "str" | "punct"; v: string };

/** Lexes JS/TS just enough to find module specifiers: comments and template bodies are skipped. */
export function extractImports(source: string): ExtractedFile {
	const toks: Tok[] = [];
	const comments: string[] = [];
	let i = 0;
	const n = source.length;
	while (i < n) {
		const c = source[i]!;
		const d = source[i + 1];
		if (c === "/" && d === "/") {
			const end = source.indexOf("\n", i);
			comments.push(source.slice(i + 2, end === -1 ? n : end));
			i = end === -1 ? n : end;
		} else if (c === "/" && d === "*") {
			const end = source.indexOf("*/", i + 2);
			comments.push(source.slice(i + 2, end === -1 ? n : end));
			i = end === -1 ? n : end + 2;
		} else if (c === '"' || c === "'") {
			let j = i + 1;
			let v = "";
			while (j < n && source[j] !== c && source[j] !== "\n") {
				if (source[j] === "\\") {
					v += source[j + 1] ?? "";
					j += 2;
				} else v += source[j++];
			}
			toks.push({ t: "str", v });
			i = j + 1;
		} else if (c === "`") {
			// Template literal: opaque (dynamic specifiers are not resolvable statically).
			let j = i + 1;
			let depth = 0;
			while (j < n) {
				if (source[j] === "\\") j += 2;
				else if (depth === 0 && source[j] === "`") break;
				else if (source[j] === "$" && source[j + 1] === "{") {
					depth++;
					j += 2;
				} else if (depth > 0 && source[j] === "}") {
					depth--;
					j++;
				} else j++;
			}
			toks.push({ t: "punct", v: "`" });
			i = j + 1;
		} else if (/[A-Za-z_$]/.test(c)) {
			let j = i + 1;
			while (j < n && /[\w$]/.test(source[j]!)) j++;
			toks.push({ t: "id", v: source.slice(i, j) });
			i = j;
		} else if (/\s/.test(c)) i++;
		else {
			toks.push({ t: "punct", v: c });
			i++;
		}
	}
	const specs: string[] = [];
	for (let k = 0; k < toks.length; k++) {
		const tk = toks[k]!;
		if (tk.t !== "str") continue;
		const prev = toks[k - 1];
		const prev2 = toks[k - 2];
		const next = toks[k + 1];
		// import "x";  import x from "x";  export * from "x";
		if (prev?.t === "id" && (prev.v === "from" || prev.v === "import") && !(prev.v === "import" && prev2?.v === ".")) {
			if (prev.v === "from") {
				// walk back to the statement keyword
				let m = k - 2;
				while (m >= 0 && !(toks[m]!.t === "id" && (toks[m]!.v === "import" || toks[m]!.v === "export")) && toks[m]!.v !== ";") m--;
				if (m >= 0 && toks[m]!.t === "id") specs.push(tk.v);
			} else specs.push(tk.v);
		}
		// import("x")  require("x")
		else if (prev?.v === "(" && next?.v === ")" && prev2?.t === "id" && (prev2.v === "import" || prev2.v === "require") && toks[k - 3]?.v !== ".") specs.push(tk.v);
	}
	const inline = new Set<ComplianceMarking>();
	for (const c of comments) {
		const m = c.match(/@compliance\s+([A-Z, ]+)/);
		if (m) for (const x of m[1]!.split(/[\s,]+/)) if (MARKING_SET.has(x)) inline.add(x as ComplianceMarking);
	}
	return { specifiers: [...new Set(specs)], inlineMarkings: [...inline].sort() };
}

// ------------------------------------------------------------------ graph

export interface SourceFile {
	/** Repo-relative POSIX path. */
	readonly path: string;
	readonly source: string;
}

export interface ComplianceRule {
	readonly marking: ComplianceMarking;
	/** Repo-relative POSIX prefix ("src/billing/") or exact path. */
	readonly pathPrefix: string;
}

export interface DependencyGraph {
	readonly nodes: readonly string[];
	readonly edges: readonly { readonly src: string; readonly dst: string }[];
	readonly compliance_tags: readonly { readonly node: string; readonly marking: ComplianceMarking; readonly source: "rule" | "inline" }[];
	readonly unresolved: readonly { readonly from: string; readonly specifier: string }[];
	readonly external: readonly string[];
	readonly graph_sha256: string;
	readonly revision: string;
}

const RESOLVE_EXT = ["", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.mjs"];

function normalize(p: string): string {
	const out: string[] = [];
	for (const part of p.split("/")) {
		if (part === "" || part === ".") continue;
		if (part === "..") out.pop();
		else out.push(part);
	}
	return out.join("/");
}

function resolveSpecifier(from: string, spec: string, files: ReadonlySet<string>): string | null {
	const dir = from.includes("/") ? from.slice(0, from.lastIndexOf("/")) : "";
	const base = normalize(`${dir}/${spec}`);
	const stems = [base];
	// TypeScript ESM: "./x.js" names "./x.ts".
	const js = base.match(/^(.*)\.(m|c)?js$/);
	if (js) stems.push(`${js[1]}.${js[2] ?? ""}ts`, `${js[1]}.tsx`);
	for (const s of stems) for (const ext of RESOLVE_EXT) if (files.has(s + ext)) return s + ext;
	return null;
}

export async function buildDependencyGraph(files: readonly SourceFile[], rules: readonly ComplianceRule[], revision: string): Promise<DependencyGraph> {
	const paths = new Set(files.map((f) => f.path));
	const edges = new Map<string, { src: string; dst: string }>();
	const tags = new Map<string, { node: string; marking: ComplianceMarking; source: "rule" | "inline" }>();
	const unresolved: { from: string; specifier: string }[] = [];
	const external = new Set<string>();
	for (const f of files) {
		const ex = extractImports(f.source);
		for (const spec of ex.specifiers) {
			if (spec.startsWith(".") || spec.startsWith("/")) {
				const dst = resolveSpecifier(f.path, spec, paths);
				if (dst && dst !== f.path) edges.set(`${f.path}\0${dst}`, { src: f.path, dst });
				else if (!dst) unresolved.push({ from: f.path, specifier: spec });
			} else external.add(spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0]!);
		}
		for (const m of ex.inlineMarkings) tags.set(`${f.path}\0${m}`, { node: f.path, marking: m, source: "inline" });
		for (const r of rules) if (f.path === r.pathPrefix || (r.pathPrefix.endsWith("/") && f.path.startsWith(r.pathPrefix))) if (!tags.has(`${f.path}\0${r.marking}`)) tags.set(`${f.path}\0${r.marking}`, { node: f.path, marking: r.marking, source: "rule" });
	}
	const nodes = [...paths].sort();
	const edgeList = [...edges.values()].sort((a, b) => (a.src + "\0" + a.dst < b.src + "\0" + b.dst ? -1 : 1));
	const tagList = [...tags.values()].sort((a, b) => (a.node + a.marking < b.node + b.marking ? -1 : 1));
	const graph_sha256 = await sha256Hex(canonicalStringify({ nodes, edges: edgeList, tags: tagList.map((t) => [t.node, t.marking]) }));
	return { nodes, edges: edgeList, compliance_tags: tagList, unresolved, external: [...external].sort(), graph_sha256, revision };
}

// ------------------------------------------------------------------ engines

export interface ImpactPath {
	readonly from: string;
	readonly to: string;
	readonly marking: ComplianceMarking;
	/** Edited file first, restricted file last, following importers. */
	readonly hops: readonly string[];
}

export interface BlastRadiusReport {
	readonly edited_paths: readonly string[];
	readonly impacted_markings: readonly ComplianceMarking[];
	readonly paths: readonly ImpactPath[];
	readonly affected: readonly string[];
	readonly graph_sha256: string;
	readonly revision: string;
	readonly engine: "duckdb" | "js";
}

export interface BlastRadiusEngine {
	load(graph: DependencyGraph): void | Promise<void>;
	/** Files that transitively import any edited file (edited files included). */
	affected(edited: readonly string[]): readonly string[] | Promise<readonly string[]>;
}

/** Shortest importer path from each edited file to each tagged affected file (BFS over reverse edges). */
function shortestPaths(graph: DependencyGraph, edited: readonly string[], affected: ReadonlySet<string>): ImpactPath[] {
	const importers = new Map<string, string[]>();
	for (const e of graph.edges) importers.set(e.dst, [...(importers.get(e.dst) ?? []), e.src]);
	const tagged = graph.compliance_tags.filter((t) => affected.has(t.node));
	const out: ImpactPath[] = [];
	for (const start of [...edited].sort()) {
		const prev = new Map<string, string | null>([[start, null]]);
		const queue = [start];
		while (queue.length) {
			const cur = queue.shift()!;
			for (const nx of (importers.get(cur) ?? []).slice().sort()) if (!prev.has(nx)) {
				prev.set(nx, cur);
				queue.push(nx);
			}
		}
		for (const t of tagged) {
			if (!prev.has(t.node)) continue;
			const hops: string[] = [];
			for (let at: string | null = t.node; at !== null; at = prev.get(at) ?? null) hops.unshift(at);
			out.push({ from: start, to: t.node, marking: t.marking, hops });
		}
	}
	// Keep the shortest path per (marking, to).
	const best = new Map<string, ImpactPath>();
	for (const p of out) {
		const k = `${p.marking}\0${p.to}`;
		const cur = best.get(k);
		if (!cur || p.hops.length < cur.hops.length) best.set(k, p);
	}
	return [...best.values()].sort((a, b) => (a.marking + a.to < b.marking + b.to ? -1 : 1));
}

export async function analyzeImpact(engine: BlastRadiusEngine, graph: DependencyGraph, edited: readonly string[], kind: "duckdb" | "js"): Promise<BlastRadiusReport> {
	const affected = [...(await engine.affected(edited))].sort();
	const set = new Set(affected);
	const markings = [...new Set(graph.compliance_tags.filter((t) => set.has(t.node)).map((t) => t.marking))].sort() as ComplianceMarking[];
	return { edited_paths: [...edited].sort(), impacted_markings: markings, paths: shortestPaths(graph, edited, set), affected, graph_sha256: graph.graph_sha256, revision: graph.revision, engine: kind };
}

/** Reference engine: breadth-first reverse closure. */
export class JsBlastRadiusEngine implements BlastRadiusEngine {
	#importers = new Map<string, string[]>();
	load(graph: DependencyGraph): void {
		this.#importers = new Map();
		for (const e of graph.edges) this.#importers.set(e.dst, [...(this.#importers.get(e.dst) ?? []), e.src]);
	}
	affected(edited: readonly string[]): string[] {
		const seen = new Set(edited);
		const queue = [...edited];
		while (queue.length) for (const s of this.#importers.get(queue.shift()!) ?? []) if (!seen.has(s)) {
			seen.add(s);
			queue.push(s);
		}
		return [...seen];
	}
}

/** The two calls the DuckDB engine needs; a DuckDB-WASM connection (sync or async) adapts to it. */
export interface SqlRunner {
	exec(sql: string, params?: readonly unknown[]): Promise<void> | void;
	all(sql: string, params?: readonly unknown[]): Promise<Record<string, unknown>[]> | Record<string, unknown>[];
}

const BATCH = 400;

/** Reverse transitive closure in SQL: `WITH RECURSIVE ... UNION` (set semantics end cycles). */
export class DuckDbBlastRadiusEngine implements BlastRadiusEngine {
	readonly #sql: SqlRunner;
	constructor(sql: SqlRunner) {
		this.#sql = sql;
	}
	async load(graph: DependencyGraph): Promise<void> {
		await this.#sql.exec("CREATE OR REPLACE TABLE nodes (id VARCHAR PRIMARY KEY)");
		await this.#sql.exec("CREATE OR REPLACE TABLE edges (src VARCHAR NOT NULL, dst VARCHAR NOT NULL)");
		await this.#sql.exec("CREATE OR REPLACE TABLE compliance_tags (node VARCHAR NOT NULL, marking VARCHAR NOT NULL, source VARCHAR NOT NULL)");
		for (let i = 0; i < graph.nodes.length; i += BATCH) {
			const chunk = graph.nodes.slice(i, i + BATCH);
			await this.#sql.exec(`INSERT INTO nodes VALUES ${chunk.map(() => "(?)").join(",")}`, chunk);
		}
		for (let i = 0; i < graph.edges.length; i += BATCH) {
			const chunk = graph.edges.slice(i, i + BATCH);
			await this.#sql.exec(`INSERT INTO edges VALUES ${chunk.map(() => "(?, ?)").join(",")}`, chunk.flatMap((e) => [e.src, e.dst]));
		}
		for (let i = 0; i < graph.compliance_tags.length; i += BATCH) {
			const chunk = graph.compliance_tags.slice(i, i + BATCH);
			await this.#sql.exec(`INSERT INTO compliance_tags VALUES ${chunk.map(() => "(?, ?, ?)").join(",")}`, chunk.flatMap((t) => [t.node, t.marking, t.source]));
		}
	}
	async affected(edited: readonly string[]): Promise<string[]> {
		if (edited.length === 0) return [];
		const rows = await this.#sql.all(
			`WITH RECURSIVE seeds(node) AS (VALUES ${edited.map(() => "(?)").join(",")}),
			 reach(node) AS (SELECT node FROM seeds UNION SELECT e.src FROM reach JOIN edges e ON e.dst = reach.node)
			 SELECT node FROM reach ORDER BY node`,
			edited,
		);
		return rows.map((r) => String(r.node));
	}
	/** Markings reached, computed in SQL (cross-check for analyzeImpact). */
	async markings(edited: readonly string[]): Promise<string[]> {
		if (edited.length === 0) return [];
		const rows = await this.#sql.all(
			`WITH RECURSIVE seeds(node) AS (VALUES ${edited.map(() => "(?)").join(",")}),
			 reach(node) AS (SELECT node FROM seeds UNION SELECT e.src FROM reach JOIN edges e ON e.dst = reach.node)
			 SELECT DISTINCT t.marking FROM reach JOIN compliance_tags t ON t.node = reach.node ORDER BY 1`,
			edited,
		);
		return rows.map((r) => String(r.marking));
	}
}
