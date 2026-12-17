// SPDX-License-Identifier: Apache-2.0
/**
 * Append-only NDJSON receipt ledger on OPFS via FileSystemSyncAccessHandle.
 *
 * Sync access handles exist only inside dedicated workers, are exclusive
 * (one per file across every tab of the origin), and write synchronously
 * with an explicit flush(), which is what makes "sealed means durable"
 * true here: append() returns only after the bytes are flushed.
 *
 * Writes only ever happen at the current end of the file. The one exception
 * is crash recovery on open: bytes after the last newline are a torn write
 * that was never a committed receipt (append() writes line + "\n" in one
 * call and only then advances head), so they are truncated away. Every
 * complete line is kept, and a ledger whose complete lines fail linkage is
 * opened read-only rather than "repaired".
 */

import type { LedgerHead, Receipt, ReceiptSink } from "../interfaces";
import { EMPTY_HEAD, assertExtends } from "../receipts";

/** Minimal structural types: the DOM lib does not ship these for workers. */
interface SyncAccessHandle {
	read(buffer: Uint8Array, options?: { at?: number }): number;
	write(buffer: Uint8Array, options?: { at?: number }): number;
	truncate(newSize: number): void;
	getSize(): number;
	flush(): void;
	close(): void;
}
interface SyncCapableFileHandle {
	createSyncAccessHandle(): Promise<SyncAccessHandle>;
}

export const LEDGER_FILE = "tarmac-ledger.ndjson";

export interface OpfsOpenResult {
	readonly sink: OpfsSyncReceiptSink;
	readonly recoveredBytes: number;
}

export function opfsSyncSupported(): boolean {
	return (
		typeof navigator !== "undefined" &&
		typeof navigator.storage?.getDirectory === "function" &&
		typeof FileSystemFileHandle !== "undefined" &&
		"createSyncAccessHandle" in FileSystemFileHandle.prototype
	);
}

export class OpfsSyncReceiptSink implements ReceiptSink {
	readonly kind = "opfs-sync" as const;
	private readonly encoder = new TextEncoder();
	private current: LedgerHead;
	private closed = false;

	private readonly handle: SyncAccessHandle;
	private readonly receipts: Receipt[];
	readonly readOnlyReason: string | null;

	private constructor(handle: SyncAccessHandle, receipts: Receipt[], readOnlyReason: string | null) {
		this.handle = handle;
		this.receipts = receipts;
		this.readOnlyReason = readOnlyReason;
		const last = receipts[receipts.length - 1];
		this.current = last ? { seq: last.payload.seq, hash: last.receiptHash } : EMPTY_HEAD;
	}

	/** Must be called from a dedicated worker. Throws if the handle is
	 * unavailable (e.g. another tab already holds it). */
	static async open(fileName = LEDGER_FILE): Promise<OpfsOpenResult> {
		const root = await navigator.storage.getDirectory();
		const file = (await root.getFileHandle(fileName, { create: true })) as unknown as SyncCapableFileHandle;
		const handle = await file.createSyncAccessHandle();

		const size = handle.getSize();
		const bytes = new Uint8Array(size);
		if (size > 0) handle.read(bytes, { at: 0 });

		// Torn-write recovery: drop bytes after the last newline.
		const lastNewline = bytes.lastIndexOf(0x0a);
		const committedLength = lastNewline + 1;
		const recoveredBytes = size - committedLength;
		if (recoveredBytes > 0) {
			handle.truncate(committedLength);
			handle.flush();
		}

		const text = new TextDecoder().decode(bytes.subarray(0, committedLength));
		const receipts: Receipt[] = [];
		let readOnlyReason: string | null = null;
		let head = EMPTY_HEAD;
		for (const [lineNo, line] of text.split("\n").entries()) {
			if (line.length === 0) continue;
			try {
				const r = JSON.parse(line) as Receipt;
				assertExtends(head, r);
				receipts.push(r);
				head = { seq: r.payload.seq, hash: r.receiptHash };
			} catch (error) {
				readOnlyReason = `ledger line ${lineNo + 1} does not extend the chain (${(error as Error).message}); opened read-only`;
				break;
			}
		}
		return { sink: new OpfsSyncReceiptSink(handle, receipts, readOnlyReason), recoveredBytes };
	}

	head(): LedgerHead {
		return this.current;
	}

	append(receipt: Receipt): void {
		if (this.closed) throw new Error("ledger closed");
		if (this.readOnlyReason) throw new Error(this.readOnlyReason);
		assertExtends(this.current, receipt);
		const line = this.encoder.encode(JSON.stringify(receipt) + "\n");
		const at = this.handle.getSize();
		const written = this.handle.write(line, { at });
		if (written !== line.byteLength) {
			// Leave the torn tail for open()-time recovery; head is not advanced.
			throw new Error(`short write: ${written}/${line.byteLength} bytes`);
		}
		this.handle.flush();
		this.receipts.push(receipt);
		this.current = { seq: receipt.payload.seq, hash: receipt.receiptHash };
	}

	readAll(): readonly Receipt[] {
		return [...this.receipts];
	}

	close(): void {
		if (this.closed) return;
		this.closed = true;
		this.handle.close();
	}
}
