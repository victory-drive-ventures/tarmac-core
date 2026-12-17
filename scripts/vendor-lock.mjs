// SPDX-License-Identifier: Apache-2.0
//
// vendor-lock.sha256.json: a SHA-256 for every installed production package
// (each package-lock.json entry under node_modules/ not marked dev, optional or link), computed over the
// package's files as installed, plus a SHA-256 over package-lock.json's dependency entries.
//
//   node scripts/vendor-lock.mjs           write the manifest
//   node scripts/vendor-lock.mjs --check   recompute and exit 1 on any drift
//
// This pins what is on disk; it does not copy dependencies into the repo. A
// package whose bytes change after install (a tampered tarball, a postinstall
// rewrite, a silent re-resolve) shows up as drift. No network, no processes.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "vendor-lock.sha256.json");
const sha = (b) => createHash("sha256").update(b).digest("hex");

function treeHash(dir) {
	const lines = [];
	const walk = (d) => {
		for (const name of readdirSync(d).sort()) {
			if (name === "node_modules") continue;
			const p = join(d, name);
			const st = lstatSync(p);
			if (st.isSymbolicLink()) lines.push(`${relative(dir, p).split(sep).join("/")}\0link`);
			else if (st.isDirectory()) walk(p);
			else if (st.isFile()) lines.push(`${relative(dir, p).split(sep).join("/")}\0${sha(readFileSync(p))}`);
		}
	};
	walk(dir);
	return sha(lines.join("\n"));
}

function compute() {
	const lockRaw = readFileSync(join(root, "package-lock.json"));
	const lock = JSON.parse(lockRaw.toString("utf8"));
	const packages = {};
	const missing = [];
	for (const [path, meta] of Object.entries(lock.packages ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))) {
		// Local file: packages (e.g. ../tarmac-core) are pinned by their own git history, not here.
		if (!path.startsWith("node_modules/") || meta.dev || meta.optional || meta.devOptional || meta.link) continue;
		const dir = join(root, ...path.split("/"));
		if (!existsSync(dir)) {
			missing.push(path);
			continue;
		}
		packages[path] = { version: meta.version ?? null, sha256: treeHash(dir) };
	}
	// The lockfile digest covers its dependency entries only, so bumping this package's own version is not drift.
	const deps = Object.fromEntries(Object.entries(lock.packages ?? {}).filter(([k]) => k !== "").sort(([a], [b]) => (a < b ? -1 : 1)));
	return { format: "vdv.vendor-lock/v1", scope: "production", lockfile_sha256: sha(JSON.stringify(deps)), count: Object.keys(packages).length, packages, missing };
}

const now = compute();
if (process.argv.includes("--check")) {
	if (!existsSync(out)) {
		console.error("vendor-lock: vendor-lock.sha256.json is missing; run node scripts/vendor-lock.mjs");
		process.exit(1);
	}
	const want = JSON.parse(readFileSync(out, "utf8"));
	const drift = [];
	if (want.lockfile_sha256 !== now.lockfile_sha256) drift.push("package-lock.json dependency entries changed");
	const keys = new Set([...Object.keys(want.packages ?? {}), ...Object.keys(now.packages)]);
	for (const k of [...keys].sort()) if (want.packages?.[k]?.sha256 !== now.packages[k]?.sha256) drift.push(`${k}: ${want.packages?.[k]?.sha256?.slice(0, 12) ?? "absent"} -> ${now.packages[k]?.sha256?.slice(0, 12) ?? "absent"}`);
	if (drift.length) {
		console.error(`vendor-lock: ${drift.length} drift(s)\n  ${drift.join("\n  ")}`);
		process.exit(1);
	}
	console.log(`vendor-lock: ${now.count} production packages match`);
} else {
	writeFileSync(out, `${JSON.stringify(now, null, 2)}\n`);
	console.log(`vendor-lock: wrote ${now.count} production packages${now.missing.length ? `, ${now.missing.length} not installed` : ""}`);
}
