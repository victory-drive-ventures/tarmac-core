// SPDX-License-Identifier: Apache-2.0
/**
 * Build-time Rego -> Wasm compiler (Node only; never shipped to the browser).
 *
 * Runs `opa build -t wasm -e <entrypoint>` over one or more roots and pulls
 * policy.wasm out of the bundle tarball with a minimal USTAR reader (Windows' bsdtar misreads
 * `C:\...` as a remote host, so no system tar). A missing
 * `opa` binary FAILS the build: Tarmac has no hand-written TypeScript policy
 * mirror to fall back to, and shipping an enclave with no policy would only
 * ever deny.
 */

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { gunzipSync } from "node:zlib";

const run = promisify(execFile);

export interface RegoTarget {
	/** Output name: served as /policy/<name>.wasm. */
	readonly name: string;
	/** Directories (policies and data.json files) passed to `opa build`. */
	readonly roots: readonly string[];
	readonly entrypoint: string;
}

export interface CompiledPolicy {
	readonly name: string;
	readonly entrypoint: string;
	readonly wasm: Uint8Array;
	readonly sha256: string;
}

export function extractFromTar(tar: Uint8Array, entryName: string): Uint8Array | null {
	const text = (a: number, b: number) => new TextDecoder().decode(tar.subarray(a, b)).replace(/\0.*$/s, "");
	let offset = 0;
	while (offset + 512 <= tar.length) {
		const header = tar.subarray(offset, offset + 512);
		if (header.every((b) => b === 0)) break;
		const name = text(offset, offset + 100).replace(/^\.?\/+/, "");
		const size = parseInt(text(offset + 124, offset + 136).trim(), 8) || 0;
		const start = offset + 512;
		if (name === entryName) return tar.subarray(start, start + size);
		offset = start + Math.ceil(size / 512) * 512;
	}
	return null;
}

export async function opaAvailable(opaBinary = "opa"): Promise<boolean> {
	try {
		await run(opaBinary, ["version"]);
		return true;
	} catch {
		return false;
	}
}

export async function compileRegoToWasm(target: RegoTarget, opaBinary = process.env.OPA_BINARY ?? "opa"): Promise<CompiledPolicy> {
	const work = await mkdtemp(join(tmpdir(), "tarmac-rego-"));
	const out = join(work, "bundle.tar.gz");
	try {
		await run(
			opaBinary,
			["build", "-t", "wasm", "-e", target.entrypoint, "--ignore", "*_test.rego", "-o", out, ...target.roots.map((r) => resolve(r))],
			{ windowsHide: true },
		).catch((error: { stderr?: string; message: string }) => {
			throw new Error(`opa build failed for "${target.name}": ${(error.stderr || error.message).trim()}`);
		});
		const wasm = extractFromTar(gunzipSync(await readFile(out)), "policy.wasm");
		if (!wasm) throw new Error(`opa build for "${target.name}" produced no policy.wasm`);
		const bytes = new Uint8Array(wasm);
		return {
			name: target.name,
			entrypoint: target.entrypoint,
			wasm: bytes,
			sha256: createHash("sha256").update(bytes).digest("hex"),
		};
	} finally {
		await rm(work, { recursive: true, force: true });
	}
}

export { coreGateTargets, CORE_POLICIES_DIR } from "./targets.ts";

/** Every .rego / data.json file under the target's roots (for watchers). */
export async function policySourceFiles(target: RegoTarget): Promise<string[]> {
	const files: string[] = [];
	const walk = async (dir: string) => {
		for (const entry of await readdir(dir, { withFileTypes: true })) {
			const p = join(dir, entry.name);
			if (entry.isDirectory()) await walk(p);
			else if (/\.(rego|json)$/.test(entry.name) && !entry.name.endsWith("_test.rego")) files.push(p);
		}
	};
	for (const root of target.roots) await walk(resolve(root));
	return files;
}
