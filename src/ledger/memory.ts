// SPDX-License-Identifier: Apache-2.0
import type { LedgerHead, Receipt, ReceiptSink } from "../interfaces";
import { EMPTY_HEAD, assertExtends } from "../receipts";

/** In-memory append-only sink: the fallback when OPFS sync access is
 * unavailable (another tab holds the handle, or no OPFS at all). */
export class MemoryReceiptSink implements ReceiptSink {
	readonly kind = "memory" as const;
	private readonly receipts: Receipt[] = [];
	private current: LedgerHead = EMPTY_HEAD;

	head(): LedgerHead {
		return this.current;
	}

	append(receipt: Receipt): void {
		assertExtends(this.current, receipt);
		this.receipts.push(receipt);
		this.current = { seq: receipt.payload.seq, hash: receipt.receiptHash };
	}

	readAll(): readonly Receipt[] {
		return [...this.receipts];
	}
}
