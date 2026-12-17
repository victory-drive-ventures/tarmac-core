// SPDX-License-Identifier: Apache-2.0
/**
 * LoopbackInferenceClient: talks only to an OpenAI-compatible server bound to
 * 127.0.0.1 (llama-server, Ollama). It performs no I/O of its own: the host
 * hands in a transport (globalThis.fetch in a browser or Node), and every
 * URL is checked to be http://127.0.0.1:<allowed port>/... before the
 * transport sees it. `localhost` is refused because it can resolve to ::1 or
 * be remapped in a hosts file; link-local, .local and .internal are refused.
 */

export type Transport = (url: string, init: { method: "POST"; headers: Record<string, string>; body: string; signal?: AbortSignal }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface LoopbackOptions {
	readonly port: number;
	readonly allowedPorts: readonly number[];
	readonly transport: Transport;
	readonly timeoutMs?: number;
}

export interface ChatMessage {
	readonly role: "system" | "user" | "assistant";
	readonly content: string;
}

export function assertLoopbackUrl(url: string, allowedPorts: readonly number[]): URL {
	let u: URL;
	try {
		u = new URL(url);
	} catch {
		throw new Error("loopback: not a URL");
	}
	if (u.protocol !== "http:") throw new Error("loopback: only http on 127.0.0.1");
	if (u.hostname !== "127.0.0.1") throw new Error(`loopback: host ${u.hostname} refused; only 127.0.0.1`);
	if (u.username || u.password) throw new Error("loopback: credentials in URL refused");
	const port = Number(u.port);
	if (!allowedPorts.includes(port)) throw new Error(`loopback: port ${u.port || "(default)"} not allowed`);
	return u;
}

export class LoopbackInferenceClient {
	readonly #base: string;
	readonly #o: LoopbackOptions;

	constructor(options: LoopbackOptions) {
		this.#o = options;
		this.#base = `http://127.0.0.1:${options.port}`;
		assertLoopbackUrl(this.#base, options.allowedPorts);
	}

	async chat(model: string, messages: readonly ChatMessage[], options: { readonly maxTokens?: number; readonly temperature?: number } = {}): Promise<string> {
		const url = assertLoopbackUrl(`${this.#base}/v1/chat/completions`, this.#o.allowedPorts).toString();
		const ctl = new AbortController();
		const timer = setTimeout(() => ctl.abort(), this.#o.timeoutMs ?? 120_000);
		try {
			const res = await this.#o.transport(url, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ model, messages, max_tokens: options.maxTokens ?? 1024, temperature: options.temperature ?? 0, stream: false }),
				signal: ctl.signal,
			});
			if (!res.ok) throw new Error(`loopback: server answered ${res.status}`);
			const body = (await res.json()) as { choices?: { message?: { content?: unknown } }[] };
			const content = body.choices?.[0]?.message?.content;
			if (typeof content !== "string") throw new Error("loopback: response has no message content");
			return content;
		} finally {
			clearTimeout(timer);
		}
	}
}
