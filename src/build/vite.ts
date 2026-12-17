// SPDX-License-Identifier: Apache-2.0
/**
 * Vite plugins:
 *
 *   tarmacIsolation()  COOP/COEP/CORP (+ CSP in preview) on every dev and
 *                      preview response, including Vite's own.
 *   tarmacRego()       Rego -> Wasm at build start; in dev, serves
 *                      /policy/<name>.wasm from memory, watches the .rego
 *                      sources, recompiles on save, and pushes a
 *                      `tarmac:policy` HMR event so the app hot-swaps the new
 *                      module into the running worker without a reload. A
 *                      compile error is pushed as `tarmac:policy-error` and
 *                      the last good policy stays live. In build, emits
 *                      policy/<name>.wasm + policy/index.json as assets.
 */

import { resolve, sep } from "node:path";
import type { Plugin, ViteDevServer } from "vite";
import { isolationHeadersFor, type IsolationOptions } from "../isolation/headers.ts";
import { compileRegoToWasm, policySourceFiles, type CompiledPolicy, type RegoTarget } from "./compile.ts";

export type { RegoTarget } from "./compile.ts";

import type { PolicyIndex } from "../interfaces.ts";

export type { PolicyIndex, PolicyIndexEntry } from "../interfaces.ts";

export const POLICY_EVENT = "tarmac:policy";
export const POLICY_ERROR_EVENT = "tarmac:policy-error";

export function tarmacIsolation(options: Omit<IsolationOptions, "csp"> & { readonly previewCsp?: boolean } = {}): Plugin {
	const stamp =
		(csp: boolean) =>
		(req: { url?: string }, res: { setHeader(k: string, v: string): void }, next: () => void) => {
			const pathname = (req.url ?? "/").split("?")[0] ?? "/";
			for (const [k, v] of Object.entries(isolationHeadersFor(pathname, { ...options, csp }))) res.setHeader(k, v);
			next();
		};
	return {
		name: "tarmac:isolation",
		configureServer(server) {
			server.middlewares.use(stamp(false));
		},
		configurePreviewServer(server) {
			server.middlewares.use(stamp(options.previewCsp ?? true));
		},
	};
}

export interface TarmacRegoOptions {
	readonly targets: readonly RegoTarget[];
	/** URL/asset directory. Default "policy". */
	readonly dir?: string;
	readonly opaBinary?: string;
}

export function tarmacRego(options: TarmacRegoOptions): Plugin {
	const dir = options.dir ?? "policy";
	const compiled = new Map<string, CompiledPolicy>();

	const compile = async (target: RegoTarget) => {
		const result = await compileRegoToWasm(target, options.opaBinary);
		compiled.set(target.name, result);
		return result;
	};

	const index = (): PolicyIndex => ({
		format: "tarmac.policy-index/v1",
		policies: options.targets.map((t) => {
			const c = compiled.get(t.name)!;
			return { name: t.name, entrypoint: t.entrypoint, sha256: c.sha256, file: `${dir}/${t.name}.wasm`, bytes: c.wasm.byteLength };
		}),
	});

	const rootsOf = (t: RegoTarget) => t.roots.map((r) => resolve(r) + sep);

	return {
		name: "tarmac:rego",

		async buildStart() {
			await Promise.all(options.targets.map(compile));
			for (const t of options.targets) for (const f of await policySourceFiles(t)) this.addWatchFile(f);
		},

		configureServer(server: ViteDevServer) {
			server.middlewares.use((req, res, next) => {
				const pathname = (req.url ?? "").split("?")[0] ?? "";
				if (pathname === `/${dir}/index.json`) {
					res.setHeader("Content-Type", "application/json");
					res.setHeader("Cache-Control", "no-store");
					res.end(JSON.stringify(index()));
					return;
				}
				const m = pathname.match(new RegExp(`^/${dir}/([A-Za-z0-9_-]+)\\.wasm$`));
				const hit = m ? compiled.get(m[1]!) : undefined;
				if (hit) {
					res.setHeader("Content-Type", "application/wasm");
					res.setHeader("Cache-Control", "no-store");
					res.end(Buffer.from(hit.wasm));
					return;
				}
				next();
			});

			for (const t of options.targets) for (const r of t.roots) server.watcher.add(resolve(r));

			const onChange = async (file: string) => {
				if (!/\.(rego|json)$/.test(file)) return;
				const abs = resolve(file);
				const affected = options.targets.filter((t) => rootsOf(t).some((r) => abs.startsWith(r)));
				for (const t of affected) {
					try {
						const result = await compile(t);
						server.ws.send({ type: "custom", event: POLICY_EVENT, data: { name: t.name, sha256: result.sha256 } });
						server.config.logger.info(`[tarmac] recompiled ${t.name} -> ${result.sha256.slice(0, 12)}`, { timestamp: true });
					} catch (error) {
						server.ws.send({ type: "custom", event: POLICY_ERROR_EVENT, data: { name: t.name, message: (error as Error).message } });
						server.config.logger.error(`[tarmac] ${(error as Error).message}`, { timestamp: true });
					}
				}
			};
			server.watcher.on("change", onChange);
			server.watcher.on("add", onChange);
		},

		handleHotUpdate(ctx) {
			// Policy sources are not modules; the custom event above handles them.
			if (/\.rego$/.test(ctx.file)) return [];
			return undefined;
		},

		generateBundle() {
			for (const t of options.targets) {
				const c = compiled.get(t.name)!;
				this.emitFile({ type: "asset", fileName: `${dir}/${t.name}.wasm`, source: c.wasm });
			}
			this.emitFile({ type: "asset", fileName: `${dir}/index.json`, source: JSON.stringify(index(), null, 2) });
		},
	};
}
