// SPDX-License-Identifier: Apache-2.0
/**
 * The enclave's dedicated-worker shell. Import this module from a worker
 * entry file (`import "@airlock/tarmac/worker"`); importing it installs the
 * message handler around createEnclaveRuntime (runtime.ts).
 *
 * What only the worker provides:
 *   - the device signing key, persisted as an opaque non-extractable
 *     CryptoKey in IndexedDB (structured clone keeps it non-extractable);
 *   - the OPFS FileSystemSyncAccessHandle ledger (worker-only API);
 *   - the worker's own crossOriginIsolated report.
 *
 * Zero network: policy bytes arrive by postMessage from the host.
 */

import { createSigningIdentity, generateSigningKeyPair, identityFromKeyPair, type SigningIdentity } from "../crypto";
import type { ReceiptSink } from "../interfaces";
import { MemoryReceiptSink } from "../ledger/memory";
import { OpfsSyncReceiptSink, opfsSyncSupported } from "../ledger/opfs-sync";
import type { EnclaveRequest, EnclaveResponse } from "./protocol";
import { createEnclaveRuntime } from "./runtime";

interface WorkerScope {
	postMessage(message: unknown): void;
	addEventListener(type: "message", listener: (event: MessageEvent<EnclaveRequest>) => void): void;
	readonly crossOriginIsolated?: boolean;
	readonly isSecureContext?: boolean;
}
const scope = globalThis as unknown as WorkerScope;

const DB_NAME = "tarmac-enclave";
const STORE = "keys";
const DEVICE_KEY = "device";

function idbRequest<T>(req: IDBRequest<T>): Promise<T> {
	return new Promise((resolve, reject) => {
		req.onsuccess = () => resolve(req.result);
		req.onerror = () => reject(req.error);
	});
}

async function loadOrCreateDeviceKey(): Promise<{ identity: SigningIdentity; persisted: boolean }> {
	try {
		const open = indexedDB.open(DB_NAME, 1);
		open.onupgradeneeded = () => open.result.createObjectStore(STORE);
		const db = await idbRequest(open);
		const existing = (await idbRequest(db.transaction(STORE).objectStore(STORE).get(DEVICE_KEY))) as CryptoKeyPair | undefined;
		if (existing?.privateKey && existing.publicKey) {
			return { identity: await identityFromKeyPair(existing), persisted: true };
		}
		const pair = await generateSigningKeyPair();
		await idbRequest(db.transaction(STORE, "readwrite").objectStore(STORE).put(pair, DEVICE_KEY));
		return { identity: await identityFromKeyPair(pair), persisted: true };
	} catch {
		return { identity: await createSigningIdentity(), persisted: false };
	}
}

async function openSink(): Promise<{ sink: ReceiptSink; note: string | null }> {
	if (!opfsSyncSupported()) return { sink: new MemoryReceiptSink(), note: "OPFS sync access unavailable: receipts held in memory" };
	try {
		const { sink, recoveredBytes } = await OpfsSyncReceiptSink.open();
		if (sink.readOnlyReason) {
			sink.close();
			return { sink: new MemoryReceiptSink(), note: sink.readOnlyReason };
		}
		return { sink, note: recoveredBytes > 0 ? `recovered ${recoveredBytes} torn bytes at ledger tail` : null };
	} catch (error) {
		return {
			sink: new MemoryReceiptSink(),
			note: `OPFS ledger busy or unavailable (${(error as Error).name}): receipts held in memory`,
		};
	}
}

const runtime = createEnclaveRuntime({
	emit: (event) => scope.postMessage({ event }),
	isolation: () => ({
		crossOriginIsolated: scope.crossOriginIsolated === true,
		sharedArrayBuffer: typeof SharedArrayBuffer === "function",
		opfsSyncAccess: opfsSyncSupported(),
		secureContext: scope.isSecureContext === true,
	}),
	loadKey: loadOrCreateDeviceKey,
	openSink,
});

scope.addEventListener("message", (event) => {
	const req = event.data;
	if (!req || typeof req !== "object" || typeof req.id !== "number" || typeof req.op !== "string") return;
	const { id, ...op } = req;
	runtime.handle(op).then(
		(result) => scope.postMessage({ id, ok: true, result } satisfies EnclaveResponse),
		(error: unknown) => scope.postMessage({ id, ok: false, error: error instanceof Error ? error.message : String(error) } satisfies EnclaveResponse),
	);
});
