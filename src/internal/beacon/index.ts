// SPDX-License-Identifier: Apache-2.0
/**
 * beacon: stateless poller for signed policy manifests on a static edge.
 *
 * A registry publishes an index of manifests plus one immutable signed
 * bundle per id@version as static files (any CDN). The beacon reads the
 * index, picks the newest bundle targeting this client's cohort, and, only
 * when its digest differs from the active policy, fetches the bundle and
 * hands it to flightplan, which verifies and hot-swaps it.
 *
 * Core stays offline: the beacon never performs I/O itself. The host
 * supplies a `BeaconSource` (its own fetch wrapper, a test fixture, a
 * postMessage bridge). Trust never comes from the transport: a compromised
 * edge can withhold a bundle but cannot forge one, because flightplan checks
 * the publisher signature and the Wasm digest.
 */

import type { Cohort, EnclaveHost } from "../../interfaces";
import { stageHotSwap, type FlightplanManifest, type FlightplanVerifyOptions, type StageResult } from "../flightplan";
import type { CrlLiteSource } from "./crl-lite";

export * from "./crl-lite";
export * from "./consortium-directory";

export interface BeaconSource {
	/** The registry index: { bundles: FlightplanManifest[] } (other fields ignored). */
	index(): Promise<unknown>;
	/** The signed bundle for one manifest. */
	bundle(manifest: FlightplanManifest): Promise<unknown>;
}

export type BeaconOutcome =
	| { readonly kind: "unchanged"; readonly policySha256: string | null }
	| { readonly kind: "no_bundle"; readonly cohort: Cohort }
	| { readonly kind: "source_error"; readonly message: string }
	| { readonly kind: "applied"; readonly result: Extract<StageResult, { ok: true }> }
	| { readonly kind: "rejected"; readonly result: Extract<StageResult, { ok: false }> };

export interface BeaconOptions {
	readonly source: BeaconSource;
	readonly host: Pick<EnclaveHost, "swapPolicy">;
	readonly cohort: Cohort;
	readonly verify: Omit<FlightplanVerifyOptions, "cohort">;
	/** Digest of the policy currently active in the enclave, if any. */
	readonly activeSha256?: () => string | null;
}

function semverCompare(a: string, b: string): number {
	const pa = a.split(".").map(Number);
	const pb = b.split(".").map(Number);
	for (let i = 0; i < 3; i++) {
		const d = (pa[i] ?? 0) - (pb[i] ?? 0);
		if (d !== 0) return d;
	}
	return 0;
}

/** Newest manifest per the index for `cohort` and `id` (or any id when omitted). */
export function pickManifest(index: unknown, cohort: Cohort, id?: string): FlightplanManifest | null {
	const list = (index as { bundles?: unknown } | null)?.bundles;
	if (!Array.isArray(list)) return null;
	let best: FlightplanManifest | null = null;
	for (const m of list as FlightplanManifest[]) {
		if (!m || typeof m.version !== "string" || !Array.isArray(m.cohorts) || !m.cohorts.includes(cohort)) continue;
		if (id !== undefined && m.id !== id) continue;
		if (!best || semverCompare(m.version, best.version) > 0) best = m;
	}
	return best;
}

export interface Beacon {
	/** One poll. Safe to call on any schedule: it holds no state between calls. */
	tick(): Promise<BeaconOutcome>;
}

export function createBeacon(options: BeaconOptions, bundleId?: string): Beacon {
	return {
		tick: async () => {
			let index: unknown;
			try {
				index = await options.source.index();
			} catch (error) {
				return { kind: "source_error", message: error instanceof Error ? error.message : String(error) };
			}
			const manifest = pickManifest(index, options.cohort, bundleId);
			if (!manifest) return { kind: "no_bundle", cohort: options.cohort };
			const active = options.activeSha256?.() ?? null;
			if (active === manifest.policySha256) return { kind: "unchanged", policySha256: active };
			let bundle: unknown;
			try {
				bundle = await options.source.bundle(manifest);
			} catch (error) {
				return { kind: "source_error", message: error instanceof Error ? error.message : String(error) };
			}
			const result = await stageHotSwap(bundle, options.host, { ...options.verify, cohort: options.cohort });
			return result.ok ? { kind: "applied", result } : { kind: "rejected", result };
		},
	};
}

/** Minimal response shape a host fetcher must return. */
export interface BeaconResponse {
	readonly ok: boolean;
	readonly status: number;
	json(): Promise<unknown>;
}

/**
 * A BeaconSource over a static edge layout:
 *   <base>/index.json, <base>/bundles/<id>/<version>.json and
 *   <base>/crl-lite.json (signed CRL-Lite revocation list)
 * `get` is supplied by the host; core never calls the network itself.
 */
export function staticEdgeSource(base: string, get: (url: string) => Promise<BeaconResponse>): BeaconSource & CrlLiteSource {
	const root = base.replace(/\/+$/, "");
	const read = async (url: string) => {
		const res = await get(url);
		if (!res.ok) throw new Error(`beacon: ${url} answered ${res.status}`);
		return res.json();
	};
	return {
		index: () => read(`${root}/index.json`),
		crl: () => read(`${root}/crl-lite.json`),
		bundle: (m) => {
			if (!/^[a-z0-9][a-z0-9-]{2,63}$/.test(m.id) || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(m.version)) {
				return Promise.reject(new Error("beacon: manifest id/version not safe for a URL path"));
			}
			return read(`${root}/bundles/${m.id}/${m.version}.json`);
		},
	};
}
