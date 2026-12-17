// SPDX-License-Identifier: Apache-2.0
/**
 * 2-of-3 quorum custody for the keys that sign receipts, policy transitions and
 * release material.
 *
 *   hardware   a roaming WebAuthn authenticator (security key)
 *   tpm        the endpoint's non-extractable platform key
 *   recovery   an offline recovery key held by the organization
 *
 * Rules (mirrored by policies/primitives/quorum.rego, `quorum_decision`):
 *   routine    hardware + tpm must both sign. Recovery alone cannot stand in
 *              for either: a lost security key is rotated out first.
 *   rotation   any two roles, never counting the role being replaced, so a
 *              lost or stolen key cannot approve its own replacement.
 *   break_glass any two roles.
 *
 * A custody set is versioned by epoch. Each rotation is a quorum-signed in-toto
 * statement that names the previous set's digest, so the set history is a hash
 * chain: anything signed at epoch N still verifies against set N after later
 * rotations, which keeps the append-only receipt chain unbroken across a lost key.
 *
 * Signatures are ordinary DSSE signatures over one payload (one per role); each
 * is checked against exactly one pinned key with its pinned alg. No algorithm is
 * negotiated and nothing here touches the network.
 */

import { canonicalStringify, sha256Hex, type SigningIdentity } from "../../crypto";
import { DSSE_INTOTO_PAYLOAD_TYPE, intotoStatement, signDsse, verifyDsse, type DsseAlg, type DsseEnvelope, type InTotoStatement } from "../../primitives/dsse";

export type CustodyRole = "hardware" | "tpm" | "recovery";
export const CUSTODY_ROLES: readonly CustodyRole[] = ["hardware", "tpm", "recovery"];
export type QuorumAction = "routine" | "rotation" | "break_glass";

export interface CustodyKey {
	readonly kid: string;
	readonly publicKeyJwk: JsonWebKey;
	readonly alg: DsseAlg;
}

export interface CustodySet {
	readonly epoch: number;
	readonly keys: Readonly<Record<CustodyRole, CustodyKey>>;
	/** SHA-256 of the previous set's canonical JSON; null for the genesis set. */
	readonly prev: string | null;
}

export const ROTATION_PREDICATE = "https://airlock.dev/attestation/custody-rotation/v1";

export interface RotationPredicate {
	readonly from_epoch: number;
	readonly to_epoch: number;
	readonly replaced_role: CustodyRole;
	readonly new_set: CustodySet;
}

export interface QuorumFacts {
	readonly action: QuorumAction;
	readonly verified_roles: readonly CustodyRole[];
	readonly replaced_role?: CustodyRole;
}

export interface QuorumDecision {
	readonly allow: boolean;
	readonly reason_code: "quorum_ok" | "quorum_routine_needs_hardware_and_tpm" | "quorum_below_threshold" | "quorum_replaced_role_cannot_approve" | "quorum_unknown_action";
}

/** TS mirror of `quorum_decision` (Wasm parity in test/quorum-custody.test.ts). */
export function decideQuorum(f: QuorumFacts): QuorumDecision {
	const roles = new Set(f.verified_roles.filter((r) => CUSTODY_ROLES.includes(r)));
	if (f.action === "routine") return roles.has("hardware") && roles.has("tpm") ? { allow: true, reason_code: "quorum_ok" } : { allow: false, reason_code: "quorum_routine_needs_hardware_and_tpm" };
	if (f.action === "rotation") {
		if (f.replaced_role === undefined || !CUSTODY_ROLES.includes(f.replaced_role)) return { allow: false, reason_code: "quorum_unknown_action" };
		const others = [...roles].filter((r) => r !== f.replaced_role);
		if (others.length >= 2) return { allow: true, reason_code: "quorum_ok" };
		return { allow: false, reason_code: roles.has(f.replaced_role) && roles.size >= 2 ? "quorum_replaced_role_cannot_approve" : "quorum_below_threshold" };
	}
	if (f.action === "break_glass") return roles.size >= 2 ? { allow: true, reason_code: "quorum_ok" } : { allow: false, reason_code: "quorum_below_threshold" };
	return { allow: false, reason_code: "quorum_unknown_action" };
}

export function custodyKeyOf(identity: SigningIdentity, alg: DsseAlg = "ES256"): CustodyKey {
	return { kid: identity.kid, publicKeyJwk: identity.publicKeyJwk, alg };
}

export function genesisCustodySet(keys: Readonly<Record<CustodyRole, CustodyKey>>): CustodySet {
	assertDistinct(keys);
	return { epoch: 0, keys, prev: null };
}

export function custodySetDigest(set: CustodySet): Promise<string> {
	return sha256Hex(canonicalStringify(set));
}

function assertDistinct(keys: Readonly<Record<CustodyRole, CustodyKey>>): void {
	const kids = CUSTODY_ROLES.map((r) => keys[r]?.kid);
	if (kids.some((k) => typeof k !== "string" || k.length === 0)) throw new Error("quorum-custody: every role needs a key");
	if (new Set(kids).size !== kids.length) throw new Error("quorum-custody: the three roles need three different keys");
}

const enc = new TextEncoder();

/** Signs one in-toto statement with each signer; the envelope carries one signature per role. */
export async function signQuorum<P>(statement: InTotoStatement<P>, signers: readonly SigningIdentity[]): Promise<DsseEnvelope> {
	if (signers.length === 0) throw new Error("quorum-custody: no signers");
	const body = enc.encode(JSON.stringify(statement));
	const envelopes = await Promise.all(signers.map((s) => signDsse(DSSE_INTOTO_PAYLOAD_TYPE, body, s)));
	return { payloadType: DSSE_INTOTO_PAYLOAD_TYPE, payload: envelopes[0]!.payload, signatures: envelopes.flatMap((e) => e.signatures) };
}

/** Which roles of `set` produced a valid signature on the envelope (each role checked against its one pinned key). */
export async function verifiedRoles(envelope: DsseEnvelope, set: CustodySet): Promise<CustodyRole[]> {
	const out: CustodyRole[] = [];
	for (const role of CUSTODY_ROLES) {
		const k = set.keys[role];
		const v = await verifyDsse(envelope, new Map([[k.kid, { publicKeyJwk: k.publicKeyJwk, alg: k.alg, minRevocationEpoch: 0 }]]), { expectedPayloadType: DSSE_INTOTO_PAYLOAD_TYPE });
		if (v.ok) out.push(role);
	}
	return out;
}

export type QuorumVerification<P> =
	| { readonly ok: true; readonly roles: readonly CustodyRole[]; readonly statement: InTotoStatement<P> }
	| { readonly ok: false; readonly code: QuorumDecision["reason_code"] | "quorum_malformed"; readonly roles: readonly CustodyRole[] };

export async function verifyQuorum<P = unknown>(envelope: DsseEnvelope, set: CustodySet, action: QuorumAction, options: { readonly replacedRole?: CustodyRole; readonly predicateType?: string } = {}): Promise<QuorumVerification<P>> {
	let roles: CustodyRole[];
	try {
		roles = await verifiedRoles(envelope, set);
	} catch {
		return { ok: false, code: "quorum_malformed", roles: [] };
	}
	const d = decideQuorum({ action, verified_roles: roles, ...(options.replacedRole ? { replaced_role: options.replacedRole } : {}) });
	if (!d.allow) return { ok: false, code: d.reason_code, roles };
	let statement: InTotoStatement<P>;
	try {
		statement = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(envelope.payload), (c) => c.charCodeAt(0)))) as InTotoStatement<P>;
	} catch {
		return { ok: false, code: "quorum_malformed", roles };
	}
	if (options.predicateType && statement.predicateType !== options.predicateType) return { ok: false, code: "quorum_malformed", roles };
	return { ok: true, roles, statement };
}

/** A quorum-signed rotation that replaces one role's key and bumps the epoch. */
export async function rotateCustody(current: CustodySet, replaced: CustodyRole, newKey: CustodyKey, approvers: readonly SigningIdentity[]): Promise<{ readonly set: CustodySet; readonly envelope: DsseEnvelope }> {
	const set: CustodySet = { epoch: current.epoch + 1, keys: { ...current.keys, [replaced]: newKey }, prev: await custodySetDigest(current) };
	assertDistinct(set.keys);
	const predicate: RotationPredicate = { from_epoch: current.epoch, to_epoch: set.epoch, replaced_role: replaced, new_set: set };
	const statement = intotoStatement([{ name: `custody-set:${set.epoch}`, digest: { sha256: await custodySetDigest(set) } }], ROTATION_PREDICATE, predicate);
	const envelope = await signQuorum(statement, approvers);
	const v = await verifyQuorum(envelope, current, "rotation", { replacedRole: replaced });
	if (!v.ok) throw new Error(`quorum-custody: rotation refused (${v.code})`);
	return { set, envelope };
}

export type CustodyChainVerification = { readonly ok: true; readonly sets: readonly CustodySet[] } | { readonly ok: false; readonly at: number; readonly reason: string };

/**
 * Walks genesis -> each rotation and returns every set in order, so a
 * receipt signed at epoch N can be checked against sets[N].
 */
export async function verifyCustodyChain(genesis: CustodySet, rotations: readonly DsseEnvelope[]): Promise<CustodyChainVerification> {
	if (genesis.epoch !== 0 || genesis.prev !== null) return { ok: false, at: 0, reason: "genesis must be epoch 0 with no prev" };
	const sets: CustodySet[] = [genesis];
	for (const [i, env] of rotations.entries()) {
		const cur = sets[sets.length - 1]!;
		let replaced: CustodyRole | undefined;
		try {
			const p = (JSON.parse(atob(env.payload)) as InTotoStatement<RotationPredicate>).predicate;
			replaced = p.replaced_role;
		} catch {
			return { ok: false, at: i + 1, reason: "rotation is not JSON" };
		}
		if (!replaced || !CUSTODY_ROLES.includes(replaced)) return { ok: false, at: i + 1, reason: "rotation names no role" };
		const v = await verifyQuorum<RotationPredicate>(env, cur, "rotation", { replacedRole: replaced, predicateType: ROTATION_PREDICATE });
		if (!v.ok) return { ok: false, at: i + 1, reason: v.code };
		const p = v.statement.predicate;
		const next = p.new_set;
		if (p.from_epoch !== cur.epoch || p.to_epoch !== cur.epoch + 1 || next.epoch !== cur.epoch + 1) return { ok: false, at: i + 1, reason: "epochs are not consecutive" };
		if (next.prev !== (await custodySetDigest(cur))) return { ok: false, at: i + 1, reason: "prev does not name the previous set" };
		for (const r of CUSTODY_ROLES) if (r !== replaced && canonicalStringify(next.keys[r]) !== canonicalStringify(cur.keys[r])) return { ok: false, at: i + 1, reason: `rotation also changed ${r}` };
		if (v.statement.subject[0]?.digest?.sha256 !== (await custodySetDigest(next))) return { ok: false, at: i + 1, reason: "subject digest does not match the new set" };
		try {
			assertDistinct(next.keys);
		} catch (e) {
			return { ok: false, at: i + 1, reason: (e as Error).message };
		}
		sets.push(next);
	}
	return { ok: true, sets };
}
