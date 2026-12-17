// SPDX-License-Identifier: Apache-2.0
/**
 * flightplan: signed OPA/Rego Wasm bundle parser, signature verifier, and
 * enclave hot-swap stager.
 *
 * Bundle format `tarmac.policy-bundle/v1`:
 *   { manifest, publisherJwk, signature, wasmB64 }
 * where `signature` is ES256 over canonical(manifest) by the publisher key
 * and `manifest.policySha256` binds the Wasm. Verification is local and
 * ordered; the first failing stage is reported:
 *
 *   parse      structural shape of the bundle and manifest
 *   schema     optional caller-supplied schema gate (e.g. a compiled Rego
 *              schema policy) over the manifest
 *   trust      publisherKid is pinned AND is the RFC 7638 thumbprint of the
 *              carried publisher key
 *   signature  ES256 over canonical(manifest)
 *   digest     SHA-256(wasm) === manifest.policySha256
 *   cohort     this client's cohort is targeted
 *
 * `stageHotSwap` hands verified bytes to the enclave worker, which
 * recomputes the digest itself before swapping.
 */

import {
	base64UrlDecode,
	base64UrlEncode,
	canonicalStringify,
	jwkThumbprint,
	publicOnlyJwk,
	sha256Hex,
	signText,
	verifyText,
	type SigningIdentity,
} from "../../crypto";
import type { Cohort, EnclaveHost, PolicyProfile, PolicySwapResult } from "../../interfaces";
import { COHORTS } from "../../interfaces";

export const BUNDLE_FORMAT = "tarmac.policy-bundle/v1";

export interface FlightplanManifest {
	readonly format: typeof BUNDLE_FORMAT;
	readonly id: string;
	readonly version: string;
	readonly entrypoint: "tarmac/gate/decision";
	readonly policySha256: string;
	readonly alg: "ES256";
	readonly publisherKid: string;
	readonly issuedAt: string;
	readonly profile: PolicyProfile;
	readonly cohorts: readonly Cohort[];
}

export interface FlightplanBundle {
	readonly manifest: FlightplanManifest;
	readonly publisherJwk: JsonWebKey;
	readonly signature: string;
	readonly wasmB64: string;
}

export type FlightplanStage = "parse" | "schema" | "trust" | "signature" | "digest" | "cohort";

export type FlightplanVerification =
	| { readonly ok: true; readonly manifest: FlightplanManifest; readonly wasm: ArrayBuffer }
	| { readonly ok: false; readonly stage: FlightplanStage; readonly message: string; readonly violations: readonly string[] };

export interface SchemaCheckResult {
	readonly valid: boolean;
	readonly violations: readonly string[];
}

export interface FlightplanVerifyOptions {
	readonly trustedPublishers: ReadonlySet<string>;
	readonly cohort?: Cohort;
	/** Extra schema gate over the manifest; runs after parse, before trust. */
	readonly schemaCheck?: (manifest: unknown) => SchemaCheckResult;
}

const ID_RE = /^[a-z0-9][a-z0-9-]{2,63}$/;
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

/** Structural parse. Returns the violations; an empty list means well-formed. */
export function parseFlightplanBundle(raw: unknown): { readonly bundle: FlightplanBundle | null; readonly violations: readonly string[] } {
	const v: string[] = [];
	const b = (raw ?? {}) as Partial<Record<keyof FlightplanBundle, unknown>>;
	const m = (b.manifest ?? null) as Record<string, unknown> | null;
	if (!m || typeof m !== "object") return { bundle: null, violations: ["manifest missing"] };
	if (m.format !== BUNDLE_FORMAT) v.push(`manifest.format must be ${BUNDLE_FORMAT}`);
	if (typeof m.id !== "string" || !ID_RE.test(m.id)) v.push("manifest.id invalid");
	if (typeof m.version !== "string" || !SEMVER_RE.test(m.version)) v.push("manifest.version must be semver");
	if (m.entrypoint !== "tarmac/gate/decision") v.push("manifest.entrypoint must be tarmac/gate/decision");
	if (typeof m.policySha256 !== "string" || !HEX64_RE.test(m.policySha256)) v.push("manifest.policySha256 must be 64 hex");
	if (m.alg !== "ES256") v.push("manifest.alg must be ES256");
	if (typeof m.publisherKid !== "string" || m.publisherKid.length < 16) v.push("manifest.publisherKid invalid");
	if (typeof m.issuedAt !== "string" || Number.isNaN(Date.parse(m.issuedAt))) v.push("manifest.issuedAt must be an ISO time");
	if (m.profile !== "baseline" && m.profile !== "strict") v.push("manifest.profile must be baseline or strict");
	if (!Array.isArray(m.cohorts) || m.cohorts.length === 0 || !m.cohorts.every((c) => (COHORTS as readonly unknown[]).includes(c))) {
		v.push("manifest.cohorts must be a non-empty list of known cohorts");
	}
	if (typeof b.signature !== "string") v.push("signature missing");
	if (typeof b.wasmB64 !== "string") v.push("wasmB64 missing");
	if (!b.publisherJwk || typeof b.publisherJwk !== "object") v.push("publisherJwk missing");
	else if ("d" in (b.publisherJwk as object)) v.push("publisherJwk carries private key material");
	return { bundle: v.length === 0 ? (raw as FlightplanBundle) : null, violations: v };
}

export async function verifyFlightplanBundle(raw: unknown, options: FlightplanVerifyOptions): Promise<FlightplanVerification> {
	const fail = (stage: FlightplanStage, message: string, violations: readonly string[] = []): FlightplanVerification => ({ ok: false, stage, message, violations });
	if (options.schemaCheck) {
		const schema = options.schemaCheck((raw as { manifest?: unknown } | null)?.manifest ?? null);
		if (!schema.valid) return fail("schema", "manifest rejected by the schema gate", schema.violations);
	}
	const parsed = parseFlightplanBundle(raw);
	if (!parsed.bundle) return fail("parse", "bundle is not a well-formed tarmac.policy-bundle/v1", parsed.violations);
	const { manifest, publisherJwk, signature, wasmB64 } = parsed.bundle;
	if (!options.trustedPublishers.has(manifest.publisherKid)) return fail("trust", `publisher ${manifest.publisherKid.slice(0, 12)}… is not pinned on this client`);
	if ((await jwkThumbprint(publisherJwk)) !== manifest.publisherKid) return fail("trust", "carried publisher key does not match publisherKid");
	if (!(await verifyText(publicOnlyJwk(publisherJwk), canonicalStringify(manifest), signature))) return fail("signature", "ES256 signature over the manifest does not verify");
	let wasm: Uint8Array<ArrayBuffer>;
	try {
		wasm = base64UrlDecode(wasmB64);
	} catch {
		return fail("digest", "wasm payload is not valid base64url");
	}
	const digest = await sha256Hex(wasm);
	if (digest !== manifest.policySha256) return fail("digest", `policy digest mismatch: manifest ${manifest.policySha256.slice(0, 12)}…, payload ${digest.slice(0, 12)}…`);
	if (options.cohort && !manifest.cohorts.includes(options.cohort)) return fail("cohort", `bundle does not target cohort ${options.cohort}`);
	return { ok: true, manifest, wasm: wasm.buffer };
}

export interface FlightplanDraft {
	readonly id: string;
	readonly version: string;
	readonly profile: PolicyProfile;
	readonly cohorts: readonly Cohort[];
	readonly wasm: Uint8Array | ArrayBuffer;
	readonly issuedAt?: string;
}

export async function signFlightplanBundle(publisher: SigningIdentity, draft: FlightplanDraft): Promise<FlightplanBundle> {
	const wasm = new Uint8Array(draft.wasm);
	const manifest: FlightplanManifest = {
		format: BUNDLE_FORMAT,
		id: draft.id,
		version: draft.version,
		entrypoint: "tarmac/gate/decision",
		policySha256: await sha256Hex(wasm),
		alg: "ES256",
		publisherKid: publisher.kid,
		issuedAt: draft.issuedAt ?? new Date().toISOString(),
		profile: draft.profile,
		cohorts: [...draft.cohorts],
	};
	return { manifest, publisherJwk: publisher.publicKeyJwk, signature: await signText(publisher, canonicalStringify(manifest)), wasmB64: base64UrlEncode(wasm) };
}

export type StageResult =
	| { readonly ok: true; readonly manifest: FlightplanManifest; readonly swap: PolicySwapResult }
	| { readonly ok: false; readonly stage: FlightplanStage | "swap"; readonly message: string; readonly violations: readonly string[] };

/** Verify, then hot-swap into the enclave worker. Nothing reaches the worker unless every stage passed. */
export async function stageHotSwap(raw: unknown, host: Pick<EnclaveHost, "swapPolicy">, options: FlightplanVerifyOptions): Promise<StageResult> {
	const v = await verifyFlightplanBundle(raw, options);
	if (!v.ok) return v;
	const swap = await host.swapPolicy({ bytes: v.wasm, expectedSha256: v.manifest.policySha256, origin: "registry", label: `${v.manifest.id}@${v.manifest.version}` });
	if (!swap.ok) return { ok: false, stage: "swap", message: swap.error ?? "enclave refused the swap", violations: [] };
	return { ok: true, manifest: v.manifest, swap };
}
