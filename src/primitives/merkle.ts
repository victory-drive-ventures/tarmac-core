// SPDX-License-Identifier: Apache-2.0
/**
 * Domain-separated SHA-256 Merkle tree (RFC 9162 shape).
 *
 *   leaf = SHA-256(0x00 || leafBytes)
 *   node = SHA-256(0x01 || left || right)
 *
 * The prefix bytes stop a leaf from being passed off as an interior node
 * (the second-preimage attack on naive Merkle trees). An odd node at any
 * level is promoted unchanged, as RFC 9162 does; it is never duplicated, so
 * two different leaf lists cannot share a root.
 *
 * Used by Selective-Disclosure receipts (prove one claim without revealing
 * the others) and by tide's signed receipt-bundle checkpoints.
 */

import { bytesToHex } from "../crypto";

const encoder = new TextEncoder();

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
	if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new Error("merkle: expected lowercase hex");
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	return out;
}

async function digest(prefix: number, ...parts: Uint8Array[]): Promise<string> {
	const total = parts.reduce((n, p) => n + p.byteLength, 1);
	const buf = new Uint8Array(total);
	buf[0] = prefix;
	let at = 1;
	for (const p of parts) {
		buf.set(p, at);
		at += p.byteLength;
	}
	return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)));
}

/** Hash of one leaf. Strings are UTF-8 encoded. */
export async function merkleLeafHash(leaf: string | Uint8Array): Promise<string> {
	return digest(0x00, typeof leaf === "string" ? encoder.encode(leaf) : leaf);
}

async function nodeHash(left: string, right: string): Promise<string> {
	return digest(0x01, hexToBytes(left), hexToBytes(right));
}

async function nextLevel(level: readonly string[]): Promise<string[]> {
	const next: string[] = [];
	for (let i = 0; i < level.length; i += 2) {
		const right = level[i + 1];
		next.push(right === undefined ? level[i]! : await nodeHash(level[i]!, right));
	}
	return next;
}

/** Root over already-hashed leaves. The empty tree's root is SHA-256(""). */
export async function merkleRootFromHashes(leafHashes: readonly string[]): Promise<string> {
	if (leafHashes.length === 0) return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array())));
	let level = [...leafHashes];
	while (level.length > 1) level = await nextLevel(level);
	return level[0]!;
}

export async function merkleRoot(leaves: readonly (string | Uint8Array)[]): Promise<string> {
	return merkleRootFromHashes(await Promise.all(leaves.map(merkleLeafHash)));
}

export interface MerkleProofStep {
	/** Which side the sibling sits on, relative to the running hash. */
	readonly side: "left" | "right";
	readonly hash: string;
}

export interface MerkleInclusionProof {
	readonly index: number;
	readonly size: number;
	readonly path: readonly MerkleProofStep[];
}

/** Inclusion proof for leaf `index` among `leafHashes`. */
export async function merkleProof(leafHashes: readonly string[], index: number): Promise<MerkleInclusionProof> {
	if (!Number.isInteger(index) || index < 0 || index >= leafHashes.length) throw new Error("merkle: leaf index out of range");
	const path: MerkleProofStep[] = [];
	let level = [...leafHashes];
	let i = index;
	while (level.length > 1) {
		const sibling = i % 2 === 0 ? i + 1 : i - 1;
		if (sibling < level.length) path.push({ side: i % 2 === 0 ? "right" : "left", hash: level[sibling]! });
		level = await nextLevel(level);
		i = Math.floor(i / 2);
	}
	return { index, size: leafHashes.length, path };
}

/** Recomputes the root from one leaf hash and its proof path. Never throws. */
export async function verifyMerkleProof(leafHash: string, proof: MerkleInclusionProof, expectedRoot: string): Promise<boolean> {
	try {
		if (!Number.isInteger(proof.index) || !Number.isInteger(proof.size) || proof.index < 0 || proof.index >= proof.size) return false;
		// The path's shape is fixed by (index, size): a proof cannot be replayed for another position.
		const expected: ("left" | "right")[] = [];
		for (let i = proof.index, n = proof.size; n > 1; i = Math.floor(i / 2), n = Math.ceil(n / 2)) {
			const sibling = i % 2 === 0 ? i + 1 : i - 1;
			if (sibling < n) expected.push(i % 2 === 0 ? "right" : "left");
		}
		if (expected.length !== proof.path.length) return false;
		let running = leafHash;
		for (const [k, step] of proof.path.entries()) {
			if (step.side !== expected[k] || typeof step.hash !== "string") return false;
			running = step.side === "left" ? await nodeHash(step.hash, running) : await nodeHash(running, step.hash);
		}
		return running === expectedRoot;
	} catch {
		return false;
	}
}
