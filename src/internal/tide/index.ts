// SPDX-License-Identifier: Apache-2.0
/**
 * tide: rolling OPFS receipt compaction and signed receipt-bundle export.
 *
 * A device's receipt ledger grows without bound. tide cuts it into signed
 * segments: each export covers a contiguous run of receipts, commits to
 * them with a Merkle root over their receiptHashes, and is signed by the
 * device key. After export, the ledger may drop everything before the last
 * `keep` receipts; the retained tail stays anchored, because its first
 * prevHash is the exported segment's head.
 *
 * Bundle format `tarmac.tide-bundle/v1` (for a fleet verifier/aggregator):
 *   { format, exportedAt, device, firstSeq, lastSeq, count, head, anchor,
 *     merkleRoot, receipts, kid, publicKeyJwk, sig }
 * sig = ES256(canonical(everything except receipts, publicKeyJwk, sig)).
 * Receipts travel in full, so the verifier re-checks the chain, recomputes
 * the Merkle root, and verifies the segment signature, with no trust in the
 * transport and no server-side state.
 */

import { canonicalStringify, jwkThumbprint, signText, verifyText, type SigningIdentity } from "../../crypto";
import type { Cohort, Receipt } from "../../interfaces";
import { GENESIS_HASH, verifyChain } from "../../receipts";
import { merkleRootFromHashes } from "../../primitives/merkle";

export const TIDE_FORMAT = "tarmac.tide-bundle/v1";

export interface TideSegmentHeader {
	readonly format: typeof TIDE_FORMAT;
	readonly exportedAt: string;
	readonly device: { readonly kid: string; readonly cohort: Cohort };
	readonly firstSeq: number;
	readonly lastSeq: number;
	readonly count: number;
	/** receiptHash of the last receipt in the segment. */
	readonly head: string;
	/** prevHash of the first receipt (genesis for a ledger's first segment). */
	readonly anchor: string;
	readonly merkleRoot: string;
	readonly kid: string;
}

export interface TideBundle extends TideSegmentHeader {
	readonly receipts: readonly Receipt[];
	readonly publicKeyJwk: JsonWebKey;
	readonly sig: string;
}

export async function exportTideBundle(
	receipts: readonly Receipt[],
	device: SigningIdentity,
	cohort: Cohort,
	exportedAt = new Date().toISOString(),
): Promise<TideBundle> {
	if (receipts.length === 0) throw new Error("tide: nothing to export");
	const chain = await verifyChain(receipts);
	if (!chain.ok) throw new Error(`tide: refusing to export a broken chain: ${chain.reason}`);
	const first = receipts[0]!;
	const last = receipts[receipts.length - 1]!;
	const header: TideSegmentHeader = {
		format: TIDE_FORMAT,
		exportedAt,
		device: { kid: device.kid, cohort },
		firstSeq: first.payload.seq,
		lastSeq: last.payload.seq,
		count: receipts.length,
		head: last.receiptHash,
		anchor: first.prevHash,
		merkleRoot: await merkleRootFromHashes(receipts.map((r) => r.receiptHash)),
		kid: device.kid,
	};
	return { ...header, receipts: [...receipts], publicKeyJwk: device.publicKeyJwk, sig: await signText(device, canonicalStringify(header)) };
}

export interface TideVerification {
	readonly ok: boolean;
	readonly failures: readonly string[];
	readonly signers: readonly string[];
}

function headerOf(b: TideBundle): TideSegmentHeader {
	return {
		format: b.format,
		exportedAt: b.exportedAt,
		device: { kid: b.device?.kid, cohort: b.device?.cohort },
		firstSeq: b.firstSeq,
		lastSeq: b.lastSeq,
		count: b.count,
		head: b.head,
		anchor: b.anchor,
		merkleRoot: b.merkleRoot,
		kid: b.kid,
	};
}

/** Stateless verification of an exported segment. Never throws. */
export async function verifyTideBundle(raw: unknown): Promise<TideVerification> {
	const failures: string[] = [];
	try {
		const b = raw as TideBundle;
		if (!b || b.format !== TIDE_FORMAT || !Array.isArray(b.receipts) || b.receipts.length === 0) {
			return { ok: false, failures: ["not a non-empty tarmac.tide-bundle/v1"], signers: [] };
		}
		if (b.publicKeyJwk && "d" in b.publicKeyJwk) failures.push("segment key carries private key material");
		if ((await jwkThumbprint(b.publicKeyJwk)) !== b.kid || b.device?.kid !== b.kid) failures.push("segment kid does not match its key");
		if (!(await verifyText(b.publicKeyJwk, canonicalStringify(headerOf(b)), b.sig))) failures.push("segment signature does not verify");
		const chain = await verifyChain(b.receipts);
		if (!chain.ok) failures.push(`chain: ${chain.reason}`);
		const first = b.receipts[0]!;
		const last = b.receipts[b.receipts.length - 1]!;
		if (b.count !== b.receipts.length) failures.push("count does not match the receipts carried");
		if (b.firstSeq !== first.payload.seq || b.lastSeq !== last.payload.seq) failures.push("seq range does not match the receipts carried");
		if (b.anchor !== first.prevHash || (first.payload.seq === 0 && b.anchor !== GENESIS_HASH)) failures.push("anchor does not match the first receipt");
		if (b.head !== last.receiptHash) failures.push("head does not match the last receipt");
		if ((await merkleRootFromHashes(b.receipts.map((r) => r.receiptHash))) !== b.merkleRoot) failures.push("merkle root does not match the receipts");
		return { ok: failures.length === 0, failures, signers: chain.signers };
	} catch (error) {
		return { ok: false, failures: [...failures, `malformed bundle: ${String(error)}`], signers: [] };
	}
}

/** Verifies consecutive segments link: each anchor is the previous head. */
export function segmentsLink(bundles: readonly Pick<TideBundle, "anchor" | "head" | "firstSeq" | "lastSeq">[]): boolean {
	for (let i = 1; i < bundles.length; i++) {
		if (bundles[i]!.anchor !== bundles[i - 1]!.head || bundles[i]!.firstSeq !== bundles[i - 1]!.lastSeq + 1) return false;
	}
	return true;
}

export interface CompactionPlan {
	/** Receipts to export and then drop. */
	readonly export: readonly Receipt[];
	/** Receipts kept in the live ledger; the first one's prevHash is the export's head. */
	readonly retain: readonly Receipt[];
}

/** Splits a ledger into an export segment and a retained tail of at most `keep` receipts. */
export function planCompaction(receipts: readonly Receipt[], keep: number): CompactionPlan {
	if (!Number.isInteger(keep) || keep < 0) throw new Error("tide: keep must be a non-negative integer");
	const cut = Math.max(0, receipts.length - keep);
	return { export: receipts.slice(0, cut), retain: receipts.slice(cut) };
}

// ------------------------------------------------------------------ storage budget

/**
 * Default storage budget for a device: a 512 GB disk, a 40 GB free-space floor
 * below which no new inference is admitted, and a 256 MiB cap on the live
 * ledger before rolling compaction. Operators override any of them.
 */
export const DEFAULT_STORAGE_BUDGET = {
	deviceCapacityBytes: 512 * 1024 ** 3,
	diskFloorBytes: 40 * 1024 ** 3,
	maxLedgerBytes: 256 * 1024 ** 2,
} as const;

export interface StorageReading {
	/** Bytes the live ledger (OPFS or file) occupies now. */
	readonly ledgerBytes: number;
	/** Free bytes on the volume holding it. */
	readonly diskFreeBytes: number;
}

export type StorageReason = "ledger_over_cap" | "disk_below_floor" | "reading_invalid";

export interface StoragePlan {
	/** Run rolling compaction now (export old segments, keep an anchored tail). */
	readonly compact: boolean;
	/** Admit no new inference until a fresh reading is back within budget. */
	readonly blockInference: boolean;
	readonly reasons: readonly StorageReason[];
}

/**
 * Decides whether to compact before more inference. Fails closed: a missing,
 * negative or non-finite reading blocks inference and asks for compaction.
 * Compaction alone cannot fix a full disk, so a disk below the floor keeps
 * inference blocked until the caller re-reads storage after compacting.
 */
export function planStorageCompaction(reading: StorageReading, budget: Partial<typeof DEFAULT_STORAGE_BUDGET> = {}): StoragePlan {
	const b = { ...DEFAULT_STORAGE_BUDGET, ...budget };
	const ok = (n: unknown) => typeof n === "number" && Number.isFinite(n) && n >= 0;
	if (!ok(reading?.ledgerBytes) || !ok(reading?.diskFreeBytes) || !ok(b.maxLedgerBytes) || !ok(b.diskFloorBytes)) {
		return { compact: true, blockInference: true, reasons: ["reading_invalid"] };
	}
	const reasons: StorageReason[] = [];
	if (reading.ledgerBytes > b.maxLedgerBytes) reasons.push("ledger_over_cap");
	if (reading.diskFreeBytes < b.diskFloorBytes) reasons.push("disk_below_floor");
	return { compact: reasons.length > 0, blockInference: reasons.includes("disk_below_floor"), reasons };
}
