// SPDX-License-Identifier: Apache-2.0
/**
 * IS_PUBLIC_DEMO: build- and run-time flag for self-contained static Wasm
 * edge sandboxes (a public demo served as plain files from any CDN).
 *
 * The flag has exactly one source of truth, read here and nowhere else
 * (Semgrep `tarmac-public-demo-single-source`):
 *
 *   build time  a bundler define of `__TARMAC_PUBLIC_DEMO__` to the literal
 *               true/false (`publicDemoDefine()` for Vite/esbuild), so a
 *               demo bundle can dead-code-eliminate privileged branches;
 *   run time    `globalThis.IS_PUBLIC_DEMO === true`, for a static page that
 *               sets the flag before loading the bundle.
 *
 * Either source turns the demo on; nothing at run time can turn a demo
 * build off. In demo mode every privileged hook a host registers (registry
 * pulls, licence activation, key import, fleet export) throws a
 * PublicDemoRefusal instead of running, so a public sandbox can show the
 * whole control plane over fixtures without acting on a real tenant.
 */

declare const __TARMAC_PUBLIC_DEMO__: boolean | undefined;

function buildFlag(): boolean {
	return typeof __TARMAC_PUBLIC_DEMO__ !== "undefined" && __TARMAC_PUBLIC_DEMO__ === true;
}

function runtimeFlag(): boolean {
	return (globalThis as { IS_PUBLIC_DEMO?: unknown }).IS_PUBLIC_DEMO === true;
}

/** True when this bundle was built as, or this page declared itself, a public demo. */
export function isPublicDemo(): boolean {
	return buildFlag() || runtimeFlag();
}

/** Bundler `define` entries for a demo (or non-demo) build. */
export function publicDemoDefine(enabled: boolean): Record<string, string> {
	return { __TARMAC_PUBLIC_DEMO__: enabled ? "true" : "false" };
}

export class PublicDemoRefusal extends Error {
	readonly hook: string;
	constructor(hook: string) {
		super(`IS_PUBLIC_DEMO: privileged hook "${hook}" is disabled in public demo builds.`);
		this.name = "PublicDemoRefusal";
		this.hook = hook;
	}
}

/**
 * Wraps a privileged hook. In a demo the wrapper never calls `fn` and
 * throws PublicDemoRefusal instead (an async caller sees a rejection).
 * `isDemo` is injectable for tests; production code leaves the default.
 */
export function privilegedHook<A extends unknown[], R>(name: string, fn: (...args: A) => R, isDemo: () => boolean = isPublicDemo): (...args: A) => R {
	return (...args: A): R => {
		if (isDemo()) throw new PublicDemoRefusal(name);
		return fn(...args);
	};
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type HookMap = Readonly<Record<string, (...args: any[]) => unknown>>;

/** Wraps every hook in a map, so a layer above core guards its whole privileged surface in one call. */
export function guardPrivilegedHooks<M extends HookMap>(hooks: M, isDemo: () => boolean = isPublicDemo): M {
	const out: Record<string, unknown> = {};
	for (const [name, fn] of Object.entries(hooks)) {
		out[name] = privilegedHook(name, fn as (...a: unknown[]) => unknown, isDemo);
	}
	return out as M;
}
