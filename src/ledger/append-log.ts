// SPDX-License-Identifier: Apache-2.0
/**
 * Append-only OPFS line log, usable from the main thread or a worker.
 *
 * The generic substrate under any hash-chained ledger whose *record format*
 * belongs to a protocol above Tarmac (e.g. Airlock's OCSF-enveloped
 * Contestability Receipts). Tarmac owns durability and ordering; the caller
 * owns the bytes of each line and their hash linkage.
 *
 * - Worker with FileSystemSyncAccessHandle: synchronous write at end + flush.
 * - Main thread: FileSystemWritableFileStream opened with keepExistingData,
 *   seeked to the end. Only the new line is written -- never a rewrite of the
 *   whole file.
 * - Appends are serialized through one queue, so concurrent callers can never
 *   interleave or fork the chain.
 * - Open-time recovery: bytes after the last newline are a torn write that
 *   never completed an append; they are truncated. Complete lines are kept.
 */

/** Structural OPFS types (the DOM lib does not ship the worker-only ones). */
interface SyncAccessHandle {
	read(buffer: Uint8Array, options?: { at?: number }): number;
	write(buffer: Uint8Array, options?: { at?: number }): number;
	truncate(newSize: number): void;
	getSize(): number;
	flush(): void;
	close(): void;
}
interface WritableStream {
	seek(position: number): Promise<void>;
	write(data: string | Uint8Array): Promise<void>;
	truncate(size: number): Promise<void>;
	close(): Promise<void>;
}
export interface OpfsFileHandleLike {
	getFile(): Promise<{ readonly size: number; arrayBuffer(): Promise<ArrayBuffer> }>;
	createWritable(options?: { keepExistingData?: boolean }): Promise<WritableStream>;
	createSyncAccessHandle?(): Promise<SyncAccessHandle>;
}
export interface OpfsDirectoryLike {
	getFileHandle(name: string, options?: { create?: boolean }): Promise<OpfsFileHandleLike>;
}

export type AppendLogBackend = "opfs-sync" | "opfs-async" | "memory";

export interface AppendLog {
	readonly backend: AppendLogBackend;
	/** Bytes dropped by torn-write recovery when the log was opened. */
	readonly recoveredBytes: number;
	/** Every committed line, oldest first (without the trailing newline). */
	lines(): Promise<readonly string[]>;
	/** Appends one line. Rejects lines containing a newline. Serialized. */
	append(line: string): Promise<{ readonly index: number }>;
	close(): Promise<void>;
}

const NL = 0x0a;

function assertLine(line: string): void {
	if (line.includes("\n") || line.includes("\r")) throw new Error("append-log lines must not contain newlines");
}

function splitCommitted(bytes: Uint8Array): { committed: Uint8Array; torn: number; lines: string[] } {
	const committedLength = bytes.lastIndexOf(NL) + 1;
	const committed = bytes.subarray(0, committedLength);
	const lines = new TextDecoder().decode(committed).split("\n").filter((l) => l.length > 0);
	return { committed, torn: bytes.byteLength - committedLength, lines };
}

/** In-memory log: tests, SSR, and browsers without OPFS. */
export function memoryAppendLog(initial: readonly string[] = []): AppendLog {
	const lines = [...initial];
	return {
		backend: "memory",
		recoveredBytes: 0,
		lines: async () => [...lines],
		append: async (line) => {
			assertLine(line);
			lines.push(line);
			return { index: lines.length - 1 };
		},
		close: async () => undefined,
	};
}

export function opfsAvailable(): boolean {
	return typeof navigator !== "undefined" && typeof navigator.storage?.getDirectory === "function";
}

/**
 * Opens (creating if needed) `fileName` in the origin-private file system.
 * Pass `dir` to use a specific directory (tests inject a fake).
 * `preferSync: false` forces the async path even inside a worker.
 */
export async function openAppendLog(fileName: string, options: { dir?: OpfsDirectoryLike; preferSync?: boolean } = {}): Promise<AppendLog> {
	const dir = options.dir ?? ((await navigator.storage.getDirectory()) as unknown as OpfsDirectoryLike);
	const file = await dir.getFileHandle(fileName, { create: true });
	const wantSync = options.preferSync !== false && typeof file.createSyncAccessHandle === "function";
	if (wantSync) {
		try {
			return openSync(await file.createSyncAccessHandle!());
		} catch {
			// Main thread (no sync handles) or another context holds the lock: use the async path.
		}
	}
	return openAsync(file);
}

function openSync(handle: SyncAccessHandle): AppendLog {
	const size = handle.getSize();
	const bytes = new Uint8Array(size);
	if (size > 0) handle.read(bytes, { at: 0 });
	const { committed, torn, lines } = splitCommitted(bytes);
	if (torn > 0) {
		handle.truncate(committed.byteLength);
		handle.flush();
	}
	const encoder = new TextEncoder();
	let closed = false;
	return {
		backend: "opfs-sync",
		recoveredBytes: torn,
		lines: async () => [...lines],
		append: async (line) => {
			if (closed) throw new Error("append-log closed");
			assertLine(line);
			const data = encoder.encode(line + "\n");
			const written = handle.write(data, { at: handle.getSize() });
			if (written !== data.byteLength) throw new Error(`short write: ${written}/${data.byteLength} bytes`);
			handle.flush();
			lines.push(line);
			return { index: lines.length - 1 };
		},
		close: async () => {
			if (!closed) handle.close();
			closed = true;
		},
	};
}

async function openAsync(file: OpfsFileHandleLike): Promise<AppendLog> {
	const snapshot = await file.getFile();
	const bytes = new Uint8Array(await snapshot.arrayBuffer());
	const { committed, torn, lines } = splitCommitted(bytes);
	let size = committed.byteLength;
	if (torn > 0) {
		const w = await file.createWritable({ keepExistingData: true });
		await w.truncate(size);
		await w.close();
	}
	const encoder = new TextEncoder();
	let queue: Promise<unknown> = Promise.resolve();
	return {
		backend: "opfs-async",
		recoveredBytes: torn,
		lines: async () => {
			await queue;
			return [...lines];
		},
		append: (line) => {
			const run = async () => {
				assertLine(line);
				const data = encoder.encode(line + "\n");
				const w = await file.createWritable({ keepExistingData: true });
				try {
					await w.seek(size);
					await w.write(data);
				} finally {
					await w.close(); // close() commits; a failed write leaves the file as it was
				}
				size += data.byteLength;
				lines.push(line);
				return { index: lines.length - 1 };
			};
			const next = queue.then(run);
			queue = next.catch(() => undefined); // keep the queue alive; caller still sees the rejection
			return next;
		},
		close: async () => {
			await queue;
		},
	};
}
