// SPDX-License-Identifier: Apache-2.0
/**
 * esbuild plugin: `import wasm from "tarmac-policy:<name>"` resolves to the
 * compiled Rego Wasm for that target as a Uint8Array (esbuild's binary
 * loader), and esbuild watch mode rebuilds when its .rego sources change.
 * For bundling Tarmac outside Vite (edge workers, extensions, CLIs).
 */

import type { Plugin } from "esbuild";
import { compileRegoToWasm, policySourceFiles, type RegoTarget } from "./compile.ts";

const NS = "tarmac-policy";

export function tarmacRegoEsbuild(options: { readonly targets: readonly RegoTarget[]; readonly opaBinary?: string }): Plugin {
	return {
		name: "tarmac:rego",
		setup(build) {
			build.onResolve({ filter: /^tarmac-policy:/ }, (args) => ({ path: args.path.slice(NS.length + 1), namespace: NS }));
			build.onLoad({ filter: /.*/, namespace: NS }, async (args) => {
				const target = options.targets.find((t) => t.name === args.path);
				if (!target) return { errors: [{ text: `unknown Tarmac policy target "${args.path}"` }] };
				const compiled = await compileRegoToWasm(target, options.opaBinary);
				return { contents: compiled.wasm, loader: "binary", watchFiles: await policySourceFiles(target) };
			});
		},
	};
}
