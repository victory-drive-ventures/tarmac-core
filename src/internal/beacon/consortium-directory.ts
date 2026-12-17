// SPDX-License-Identifier: Apache-2.0
/**
 * Consortium directory: a signed list of recipients (domains, webhook URLs,
 * mailbox addresses) a consortium has verified or revoked. Before an
 * irreversible external commit leaves loopback, Jetway looks the recipient up
 * here; `decideEgress` (mirror of policies/primitives/egress_irreversibility.rego)
 * turns that status plus the confirmation brief into a decision.
 *
 * The directory is an in-toto statement in a DSSE envelope, signed by a pinned
 * registry key, versioned (a lower version than one already seen is a rollback)
 * and age-bounded. Nothing here fetches: the host hands in the envelope.
 */

import { verifyStatement, type DsseEnvelope, type DsseTrustedKey } from "../../primitives/dsse";

export const CONSORTIUM_DIRECTORY_PREDICATE = "https://airlock.dev/attestation/consortium-directory/v1";

export type RecipientKind = "domain" | "webhook" | "mailbox";
export type RecipientStatus = "verified" | "revoked" | "unknown";

export interface DirectoryEntry {
	readonly kind: RecipientKind;
	readonly value: string;
	readonly status: "verified" | "revoked";
	/** Domains only: also covers subdomains. */
	readonly include_subdomains?: boolean;
}

export interface ConsortiumDirectory {
	readonly version: number;
	readonly issued_at: string;
	readonly entries: readonly DirectoryEntry[];
}

export type DirectoryVerification =
	| { readonly ok: true; readonly directory: ConsortiumDirectory }
	| { readonly ok: false; readonly code: "directory_untrusted" | "directory_malformed" | "directory_rollback" | "directory_stale" };

export async function verifyConsortiumDirectory(
	envelope: DsseEnvelope,
	trusted: ReadonlyMap<string, DsseTrustedKey>,
	options: { readonly nowMs: number; readonly maxAgeMs: number; readonly minVersion?: number },
): Promise<DirectoryVerification> {
	const v = await verifyStatement<ConsortiumDirectory>(envelope, trusted, { predicateType: CONSORTIUM_DIRECTORY_PREDICATE });
	if (!v.ok) return { ok: false, code: "directory_untrusted" };
	const d = v.statement.predicate;
	const issued = Date.parse(d?.issued_at ?? "");
	if (!d || !Number.isInteger(d.version) || !Array.isArray(d.entries) || Number.isNaN(issued)) return { ok: false, code: "directory_malformed" };
	for (const e of d.entries) {
		if (!e || !["domain", "webhook", "mailbox"].includes(e.kind) || typeof e.value !== "string" || !["verified", "revoked"].includes(e.status)) return { ok: false, code: "directory_malformed" };
	}
	if (options.minVersion !== undefined && d.version < options.minVersion) return { ok: false, code: "directory_rollback" };
	if (options.nowMs - issued > options.maxAgeMs || issued - options.nowMs > 60_000) return { ok: false, code: "directory_stale" };
	return { ok: true, directory: d };
}

function normalize(kind: RecipientKind, value: string): string | null {
	const v = value.trim();
	if (kind === "domain") return /^[a-z0-9.-]+$/i.test(v) ? v.toLowerCase().replace(/\.$/, "") : null;
	if (kind === "mailbox") return /^[^@\s]+@[^@\s]+$/.test(v) ? v.toLowerCase() : null;
	try {
		const u = new URL(v);
		if (u.protocol !== "https:") return null;
		u.hash = "";
		return `${u.protocol}//${u.host.toLowerCase()}${u.pathname}${u.search}`;
	} catch {
		return null;
	}
}

/** Revoked beats verified; anything malformed or unlisted is unknown. */
export function lookupRecipient(directory: ConsortiumDirectory, kind: RecipientKind, value: string): RecipientStatus {
	const target = normalize(kind, value);
	if (target === null) return "unknown";
	const hits = directory.entries.filter((e) => {
		if (e.kind !== kind) return false;
		const ev = normalize(e.kind, e.value);
		if (ev === null) return false;
		if (ev === target) return true;
		return kind === "domain" && e.include_subdomains === true && target.endsWith(`.${ev}`);
	});
	if (hits.some((e) => e.status === "revoked")) return "revoked";
	return hits.length > 0 ? "verified" : "unknown";
}

export type Reversibility = "reversible_draft" | "irreversible_external_commit";

export interface EgressFacts {
	readonly action?: { readonly reversibility?: unknown; readonly category?: unknown };
	readonly egress?: { readonly leaves_loopback?: unknown };
	readonly directory?: { readonly status?: unknown };
	readonly brief?: { readonly side_by_side?: unknown; readonly diff_ack?: unknown; readonly dwell_ms?: unknown };
}

export interface EgressDecision {
	readonly allow: boolean;
	readonly status: "ALLOW" | "DENY" | "CHALLENGE_REQUIRED";
	readonly reason_code: string;
	readonly friction: "none" | "brief" | "blocked";
}

export const MIN_DWELL_MS: Readonly<Record<string, number>> = { wire_transfer: 30_000, bulk_delete: 20_000, production_deploy: 15_000, external_email: 10_000 };
export const DEFAULT_DWELL_MS = 10_000;

/** TS mirror of `egress_irreversibility` (Wasm parity in test/quorum-egress.test.ts). */
export function decideEgress(f: EgressFacts): EgressDecision {
	const r = (allow: boolean, status: EgressDecision["status"], reason_code: string, friction: EgressDecision["friction"]): EgressDecision => ({ allow, status, reason_code, friction });
	const rev = typeof f?.action?.reversibility === "string" ? f.action.reversibility : "";
	const cat = typeof f?.action?.category === "string" ? f.action.category : "";
	if (rev !== "reversible_draft" && rev !== "irreversible_external_commit") return r(false, "DENY", "egress_reversibility_unknown", "blocked");
	if (rev === "reversible_draft") return r(true, "ALLOW", "egress_reversible_draft", "none");
	const leaves = f.egress?.leaves_loopback !== false;
	const status = typeof f.directory?.status === "string" ? f.directory.status : "";
	if (leaves && status === "revoked") return r(false, "DENY", "egress_recipient_revoked", "blocked");
	if (leaves && status !== "verified") return r(false, "DENY", "egress_recipient_unverified", "blocked");
	if (f.brief?.side_by_side !== true) return r(false, "CHALLENGE_REQUIRED", "egress_side_by_side_required", "brief");
	if (f.brief?.diff_ack !== true) return r(false, "CHALLENGE_REQUIRED", "egress_diff_not_acknowledged", "brief");
	const dwell = typeof f.brief?.dwell_ms === "number" ? f.brief.dwell_ms : -1;
	if (dwell < (Object.hasOwn(MIN_DWELL_MS, cat) ? MIN_DWELL_MS[cat]! : DEFAULT_DWELL_MS)) return r(false, "CHALLENGE_REQUIRED", "egress_dwell_too_short", "brief");
	return r(true, "ALLOW", "egress_irreversible_confirmed", "brief");
}
