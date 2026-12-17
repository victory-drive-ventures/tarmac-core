// SPDX-License-Identifier: Apache-2.0
/**
 * WebLLMEnclaveWorker: in-browser WebGPU inference behind an integrity gate.
 *
 * The host supplies two things: the weight shards (as bytes, from OPFS or
 * Cache Storage) and an engine factory (in production a wrapper over
 * `@mlc-ai/web-llm`'s `CreateMLCEngine`, imported by the host). This module
 * imports no ML library itself. Before the engine sees one byte it checks:
 *
 *   - the model is in the manifest and pinned (sha256 recorded);
 *   - every shard's SHA-256 equals the pinned per-shard digest, and the
 *     digest of the sorted shard list equals the model's sha256 (SRI);
 *   - optionally, a WebAuthn/TPM attestation quote binds this load: the host
 *     signs SHA-256(model sha256 ‖ nonce), and the quote is kept with the
 *     load record so a receipt can cite it.
 */

import type { ModelEntry } from "./manifest";

export interface ShardSource {
	/** Shard name -> bytes. */
	shards(modelId: string): Promise<ReadonlyMap<string, Uint8Array>>;
}

export interface EnclaveEngine {
	chat(messages: readonly { role: string; content: string }[]): Promise<string>;
	unload(): Promise<void>;
}

export type EngineFactory = (modelId: string, shards: ReadonlyMap<string, Uint8Array>) => Promise<EnclaveEngine>;

export interface AttestationQuote {
	readonly scheme: "webauthn" | "tpm2";
	readonly binding: string;
	readonly quote: string;
}

export type Attestor = (bindingHex: string) => Promise<AttestationQuote>;

export interface LoadRecord {
	readonly modelId: string;
	readonly sha256: string;
	readonly shardDigests: Readonly<Record<string, string>>;
	readonly attestation: AttestationQuote | null;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
	const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes.slice()));
	return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Model digest = SHA-256 over "name:sha256\n" lines of the shards, sorted by name. */
export async function modelDigest(shardDigests: Readonly<Record<string, string>>): Promise<string> {
	const lines = Object.keys(shardDigests)
		.sort()
		.map((k) => `${k}:${shardDigests[k]}\n`)
		.join("");
	return sha256Hex(new TextEncoder().encode(lines));
}

export class WebLLMEnclaveWorker {
	#engine: EnclaveEngine | null = null;
	#record: LoadRecord | null = null;

	private readonly source: ShardSource;
	private readonly factory: EngineFactory;
	private readonly attest: Attestor | undefined;

	constructor(source: ShardSource, factory: EngineFactory, attest?: Attestor) {
		this.source = source;
		this.factory = factory;
		this.attest = attest;
	}

	get loaded(): LoadRecord | null {
		return this.#record;
	}

	async load(model: ModelEntry, nonce?: string): Promise<LoadRecord> {
		if (!model.sha256) throw new Error(`enclave: ${model.id} is not pinned; record its sha256 in the manifest first`);
		const shards = await this.source.shards(model.id);
		if (shards.size === 0) throw new Error(`enclave: no shards for ${model.id}`);
		const shardDigests: Record<string, string> = {};
		for (const [name, bytes] of shards) shardDigests[name] = await sha256Hex(bytes);
		if ((await modelDigest(shardDigests)) !== model.sha256) throw new Error(`enclave: ${model.id} weights do not match the pinned sha256`);
		let attestation: AttestationQuote | null = null;
		if (this.attest) {
			if (!nonce) throw new Error("enclave: attestation needs a nonce");
			const binding = await sha256Hex(new TextEncoder().encode(`${model.sha256}:${nonce}`));
			attestation = await this.attest(binding);
			if (attestation.binding !== binding) throw new Error("enclave: attestation quote is bound to something else");
		}
		await this.unload();
		this.#engine = await this.factory(model.id, shards);
		this.#record = { modelId: model.id, sha256: model.sha256, shardDigests, attestation };
		return this.#record;
	}

	async chat(messages: readonly { role: string; content: string }[]): Promise<string> {
		if (!this.#engine) throw new Error("enclave: no model loaded");
		return this.#engine.chat(messages);
	}

	async unload(): Promise<void> {
		await this.#engine?.unload();
		this.#engine = null;
		this.#record = null;
	}
}
