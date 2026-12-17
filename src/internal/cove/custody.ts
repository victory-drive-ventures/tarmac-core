// SPDX-License-Identifier: Apache-2.0
/**
 * cove / custody: non-extractable WebCrypto ECDSA P-256 key custody.
 *
 * The private half is generated with extractable=false and is only ever
 * handled as an opaque CryptoKey. Persistence stores the CryptoKey objects
 * themselves (IndexedDB structured clone keeps them non-extractable), never
 * key bytes. A stored pair whose private key turns out to be extractable is
 * refused, not used.
 */

import { generateSigningKeyPair, identityFromKeyPair, type SigningIdentity } from "../../crypto";

export interface KeyStore {
	load(): Promise<CryptoKeyPair | undefined>;
	save(pair: CryptoKeyPair): Promise<void>;
}

export interface KeyCustody {
	readonly identity: SigningIdentity;
	/** True when the pair was loaded from the store, false when newly generated. */
	readonly restored: boolean;
	/** Replaces the key pair. The old private key is dropped, not exported. */
	rotate(): Promise<SigningIdentity>;
}

export async function openKeyCustody(store: KeyStore): Promise<KeyCustody> {
	let pair = await store.load();
	const restored = pair !== undefined;
	if (pair && pair.privateKey.extractable) throw new Error("cove custody: stored private key is extractable; refusing to use it");
	if (!pair) {
		pair = await generateSigningKeyPair();
		await store.save(pair);
	}
	let identity = await identityFromKeyPair(pair);
	return {
		get identity() {
			return identity;
		},
		restored,
		rotate: async () => {
			const next = await generateSigningKeyPair();
			await store.save(next);
			identity = await identityFromKeyPair(next);
			return identity;
		},
	};
}

export function memoryKeyStore(): KeyStore {
	let pair: CryptoKeyPair | undefined;
	return {
		load: async () => pair,
		save: async (p) => void (pair = p),
	};
}

/** IndexedDB store (browser): the CryptoKeyPair is structured-cloned, never serialized to bytes. */
export function indexedDbKeyStore(dbName = "tarmac-cove", keyName = "device-signing"): KeyStore {
	const STORE = "keys";
	const openDb = () =>
		new Promise<IDBDatabase>((resolve, reject) => {
			const req = indexedDB.open(dbName, 1);
			req.onupgradeneeded = () => req.result.createObjectStore(STORE);
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error);
		});
	const tx = async <T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>) => {
		const db = await openDb();
		try {
			return await new Promise<T>((resolve, reject) => {
				const req = run(db.transaction(STORE, mode).objectStore(STORE));
				req.onsuccess = () => resolve(req.result);
				req.onerror = () => reject(req.error);
			});
		} finally {
			db.close();
		}
	};
	return {
		load: async () => (await tx<CryptoKeyPair | undefined>("readonly", (s) => s.get(keyName) as IDBRequest<CryptoKeyPair | undefined>)) ?? undefined,
		save: async (pair) => void (await tx("readwrite", (s) => s.put(pair, keyName))),
	};
}
