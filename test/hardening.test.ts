// SPDX-License-Identifier: Apache-2.0
import { beforeAll, describe, expect, it } from "vitest";
import { compileRegoToWasm, coreGateTargets } from "../src/build/compile";
import {
	base64UrlEncode,
	createSigningIdentity,
	createStepUpChallenge,
	createWasmPolicy,
	derToRawEcdsa,
	ECDSA_P256,
	ES256,
	guardPrivilegedHooks,
	InProcessEnclaveHost,
	isPublicDemo,
	primitiveBadges,
	privilegedHook,
	PublicDemoRefusal,
	publicDemoDefine,
	publicOnlyJwk,
	requiresStepUp,
	stepUpPolicyInput,
	verifyCounterSignature,
	verifyStepUp,
	type ConnectorCall,
	type PasskeyCredential,
	type PolicySwapRequest,
	type Receipt,
	type StepUpChallenge,
	type WebAuthnAssertion,
} from "../src/index";
import { buildCrlLite, crlLiteCheck, pollCrlLite, signCrlLite, staticEdgeSource, verifyCrlLite } from "../src/internal/beacon";
import {
	handleWindtunnelRequest,
	installWindtunnelWorker,
	replayWindtunnel,
	runWindtunnel,
	verifyWindtunnelReport,
	type WindtunnelPort,
} from "../src/internal/hangar";

const enc = new TextEncoder();

// ------------------------------------------------------------------ passkey fixture

function rawToDer(raw: Uint8Array): Uint8Array {
	const int = (b: Uint8Array) => {
		let i = 0;
		while (i < b.length - 1 && b[i] === 0) i++;
		let v = b.subarray(i);
		if (v[0]! & 0x80) v = Uint8Array.of(0, ...v);
		return Uint8Array.of(0x02, v.length, ...v);
	};
	const r = int(raw.subarray(0, 32));
	const s = int(raw.subarray(32));
	return Uint8Array.of(0x30, r.length + s.length, ...r, ...s);
}

async function passkey(rpId = "console.example") {
	const pair = await crypto.subtle.generateKey(ECDSA_P256, false, ["sign", "verify"]);
	const jwk = publicOnlyJwk(await crypto.subtle.exportKey("jwk", pair.publicKey));
	const credential: PasskeyCredential = { id: "cred-1", publicKeyJwk: jwk, signCount: 4 };
	const assert = async (ch: StepUpChallenge, o: { flags?: number; count?: number; origin?: string; challenge?: string; rp?: string } = {}): Promise<WebAuthnAssertion> => {
		const clientData = enc.encode(JSON.stringify({ type: "webauthn.get", challenge: o.challenge ?? ch.challenge, origin: o.origin ?? ch.origin }));
		const authData = new Uint8Array(37);
		authData.set(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(o.rp ?? rpId))));
		authData[32] = o.flags ?? 0x05;
		new DataView(authData.buffer).setUint32(33, o.count ?? 5);
		const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
		const signed = new Uint8Array([...authData, ...clientHash]);
		const raw = new Uint8Array(await crypto.subtle.sign(ES256, pair.privateKey, signed));
		return {
			credentialId: "cred-1",
			clientDataJSON: base64UrlEncode(clientData),
			authenticatorData: base64UrlEncode(authData),
			signature: base64UrlEncode(rawToDer(raw)),
		};
	};
	return { credential, assert, rpId };
}

describe("step-up: WebAuthn passkey counter-signatures", () => {
	const action = { frame: "jf-1", action: "mcp:egress", tool: "post", args: { to: "partner" } };
	const opts = { rpId: "console.example", origin: "https://console.example", now: 1_000 };

	it("round-trips DER <-> raw ECDSA signatures", () => {
		const raw = crypto.getRandomValues(new Uint8Array(64));
		raw[0] = 0x80;
		raw[32] = 0;
		expect(derToRawEcdsa(rawToDer(raw))).toEqual(raw);
		expect(derToRawEcdsa(Uint8Array.of(0x31, 0))).toBeNull();
	});

	it("accepts a UV assertion bound to the action and re-verifies offline for audit", async () => {
		const pk = await passkey();
		const ch = await createStepUpChallenge(action, opts);
		const res = await verifyStepUp(ch, await pk.assert(ch), pk.credential, { now: 1_010 });
		expect(res).toMatchObject({ ok: true, code: "step_up_ok", signCount: 5 });
		if (!res.ok) throw new Error("unreachable");
		expect(await verifyCounterSignature(res.counterSignature, pk.credential.publicKeyJwk, action)).toBe(true);
		expect(await verifyCounterSignature(res.counterSignature, pk.credential.publicKeyJwk, { ...action, tool: "other" })).toBe(false);
		expect(stepUpPolicyInput("mcp:egress", res, ch.actionDigest).step_up).toEqual({ verified: true, action_bound: true, user_verified: true });
		expect(stepUpPolicyInput("mcp:egress", null, ch.actionDigest).step_up.verified).toBe(false);
	});

	it("refuses every way an assertion can be wrong", async () => {
		const pk = await passkey();
		const ch = await createStepUpChallenge(action, opts);
		const code = async (a: Promise<WebAuthnAssertion>, cred = pk.credential, now = 1_010) => (await verifyStepUp(ch, await a, cred, { now })).code;
		expect(await code(pk.assert(ch), pk.credential, 5_000)).toBe("challenge_expired");
		expect(await code(pk.assert(ch, { origin: "https://evil.example" }))).toBe("origin_mismatch");
		expect(await code(pk.assert(ch, { challenge: "AAAA" }))).toBe("challenge_mismatch");
		expect(await code(pk.assert(ch, { rp: "evil.example" }))).toBe("rp_id_mismatch");
		expect(await code(pk.assert(ch, { flags: 0x04 }))).toBe("user_not_present");
		expect(await code(pk.assert(ch, { flags: 0x01 }))).toBe("user_not_verified");
		expect(await code(pk.assert(ch, { count: 4 }))).toBe("sign_count_regressed");
		expect(await code(pk.assert(ch), { ...pk.credential, id: "other" })).toBe("credential_mismatch");
		const other = await passkey();
		expect(await code(pk.assert(ch), { ...pk.credential, publicKeyJwk: other.credential.publicKeyJwk })).toBe("signature_invalid");
		const forged = { ...ch, actionDigest: "0".repeat(64) };
		expect((await verifyStepUp(forged, await pk.assert(ch), pk.credential, { now: 1_010 })).code).toBe("challenge_mismatch");
	});

	it("classifies high-risk actions", () => {
		expect(requiresStepUp("mcp:egress")).toBe(true);
		expect(requiresStepUp("mcp:read")).toBe(false);
	});
});

// ------------------------------------------------------------------ CRL-Lite

describe("beacon: CRL-Lite Bloom revocation", () => {
	const revoked = Array.from({ length: 200 }, (_, i) => `jti-revoked-${i}`);
	const valid = Array.from({ length: 5000 }, (_, i) => `jti-valid-${i}`);

	it("reports every revoked id, no listed-valid id, and survives a signed round trip", async () => {
		const filter = await buildCrlLite({ revoked, knownValid: valid, fpRate: 0.01, seq: 3, issuedAt: 100, nextUpdate: 200, salt: "s" });
		expect(filter.count).toBe(200);
		expect(filter.exceptions.length).toBeGreaterThan(0); // at 1% FP over 5000 ids some collide
		const registry = await createSigningIdentity();
		const signed = await signCrlLite(filter, registry);
		const v = await verifyCrlLite(JSON.parse(JSON.stringify(signed)), { trustedKids: new Set([registry.kid]), now: 150 });
		expect(v.ok).toBe(true);
		if (!v.ok) throw new Error("unreachable");
		for (const id of revoked) expect(await v.check.isRevoked(id)).toBe(true);
		for (const id of valid) expect(await v.check.isRevoked(id)).toBe(false);
	});

	it("is deterministic for a fixed salt", async () => {
		const a = await buildCrlLite({ revoked, seq: 1, issuedAt: 0, nextUpdate: 1, salt: "x" });
		const b = await buildCrlLite({ revoked: [...revoked].reverse(), seq: 1, issuedAt: 0, nextUpdate: 1, salt: "x" });
		expect(a).toEqual(b);
	});

	it("fails closed on untrusted key, tamper, rollback and staleness", async () => {
		const registry = await createSigningIdentity();
		const signed = await signCrlLite(await buildCrlLite({ revoked, seq: 5, issuedAt: 100, nextUpdate: 200 }), registry);
		const trusted = new Set([registry.kid]);
		expect((await verifyCrlLite(signed, { trustedKids: new Set(), now: 150 })).code).toBe("crl_untrusted_key");
		expect((await verifyCrlLite({ ...signed, filter: { ...signed.filter, count: 0 } }, { trustedKids: trusted, now: 150 })).code).toBe("crl_bad_signature");
		expect((await verifyCrlLite(signed, { trustedKids: trusted, now: 150, minSeq: 6 })).code).toBe("crl_rollback");
		expect((await verifyCrlLite(signed, { trustedKids: trusted, now: 201 })).code).toBe("crl_stale");
		expect((await verifyCrlLite(signed, { trustedKids: trusted, now: 260, graceSec: 60 })).ok).toBe(true);
		expect((await verifyCrlLite({ filter: { ...signed.filter, bits: "AA" } }, { trustedKids: trusted, now: 150 })).code).toBe("crl_malformed");
		expect((await verifyCrlLite(null, { trustedKids: trusted, now: 150 })).code).toBe("crl_malformed");
		// crlLiteCheck itself is the unverified primitive: only reachable through verifyCrlLite in product code.
		expect(await crlLiteCheck(signed.filter).isRevoked(revoked[0]!)).toBe(true);
	});

	it("polls the static edge through a host-supplied transport", async () => {
		const registry = await createSigningIdentity();
		const signed = await signCrlLite(await buildCrlLite({ revoked: ["kid-x"], seq: 1, issuedAt: 0, nextUpdate: 10 }), registry);
		const urls: string[] = [];
		const source = staticEdgeSource("https://edge.example/fleet/", async (url) => {
			urls.push(url);
			return { ok: true, status: 200, json: async () => signed };
		});
		const res = await pollCrlLite(source, { trustedKids: new Set([registry.kid]), now: 5 });
		expect(urls).toEqual(["https://edge.example/fleet/crl-lite.json"]);
		expect(res.ok).toBe(true);
		const down = staticEdgeSource("https://edge.example", async () => ({ ok: false, status: 503, json: async () => null }));
		expect(await pollCrlLite(down, { trustedKids: new Set(), now: 5 })).toMatchObject({ ok: false, code: "crl_source_error" });
	});
});

// ------------------------------------------------------------------ Windtunnel

let baseline: PolicySwapRequest;
let strictWasm: Uint8Array;

beforeAll(async () => {
	const [b, s] = await Promise.all(coreGateTargets().map((t) => compileRegoToWasm(t)));
	baseline = { bytes: b!.wasm.slice().buffer, expectedSha256: b!.sha256, origin: "build", label: "gate-baseline" };
	strictWasm = s!.wasm;
});

const call = (tool: string, action: ConnectorCall["action"], trust: "first_party" | "third_party" = "first_party"): ConnectorCall => ({
	connector: { kind: "mcp", id: "fs", trust },
	tool,
	action,
	manifestValid: true,
});

async function receipts(): Promise<Receipt[]> {
	const host = (await InProcessEnclaveHost.start(baseline)).host;
	await host.evaluate(call("read_file", "mcp:read"));
	await host.evaluate(call("post", "mcp:egress"));
	await host.evaluate(call("write_file", "mcp:write"));
	return [...(await host.exportReceipts("standard-chromium")).receipts];
}

function portPair(): [WindtunnelPort, WindtunnelPort] {
	type L = (e: { data: unknown }) => void;
	const a = new Set<L>();
	const b = new Set<L>();
	const mk = (mine: Set<L>, theirs: Set<L>): WindtunnelPort => ({
		postMessage: (m) => queueMicrotask(() => theirs.forEach((l) => l({ data: structuredClone(m) }))),
		addEventListener: (_t, l) => void mine.add(l),
		removeEventListener: (_t, l) => void mine.delete(l),
	});
	return [mk(a, b), mk(b, a)];
}

describe("hangar: Tarmac Windtunnel", () => {
	const connectors = { fs: { kind: "mcp", trust: "first_party" } };

	it("replays a policy against itself with zero flips and a stable digest", async () => {
		const rs = await receipts();
		const p = await createWasmPolicy(baseline.bytes, "tarmac/gate/decision");
		const r1 = await replayWindtunnel(rs, p, p, connectors);
		const r2 = await replayWindtunnel([...rs].reverse(), p, p, connectors);
		expect(r1).toMatchObject({ chainOk: true, replayed: 3, unchanged: 3, safeToStage: true });
		expect(r2.reportSha256).toBe(r1.reportSha256);
		expect(await verifyWindtunnelReport(r1)).toBe(true);
		expect(await verifyWindtunnelReport({ ...r1, loosened: 0, safeToStage: false })).toBe(false);
	});

	it("classifies the flips a candidate policy would make", async () => {
		const rs = await receipts();
		const base = await createWasmPolicy(baseline.bytes, "tarmac/gate/decision");
		const strict = await createWasmPolicy(strictWasm.slice().buffer, "tarmac/gate/decision");
		const tighter = await replayWindtunnel(rs, base, strict, connectors);
		expect(tighter.loosened).toBe(0);
		expect(tighter.tightened + tighter.recoded).toBe(tighter.flips.length);
		const looser = await replayWindtunnel(rs, strict, base, connectors);
		expect(looser.loosened).toBe(tighter.tightened);
		expect(looser.safeToStage).toBe(tighter.tightened === 0);
	});

	it("refuses a broken chain and runs over the worker protocol", async () => {
		const rs = await receipts();
		const p = await createWasmPolicy(baseline.bytes, "tarmac/gate/decision");
		const broken = [...rs];
		broken.splice(1, 1);
		expect(await replayWindtunnel(broken, p, p)).toMatchObject({ chainOk: false, replayed: 0, safeToStage: false });

		const [page, worker] = portPair();
		installWindtunnelWorker(worker);
		const policy = { bytes: baseline.bytes, entrypoint: "tarmac/gate/decision" };
		const viaWorker = await runWindtunnel(page, { receipts: rs, baseline: policy, candidate: policy, connectors });
		expect(viaWorker.reportSha256).toBe((await replayWindtunnel(rs, p, p, connectors)).reportSha256);
		const bad = await handleWindtunnelRequest({ type: "tarmac:windtunnel", id: "x", receipts: rs, baseline: policy, candidate: { bytes: new ArrayBuffer(8), entrypoint: "e" } });
		expect(bad.ok).toBe(false);
	});
});

// ------------------------------------------------------------------ IS_PUBLIC_DEMO

describe("IS_PUBLIC_DEMO", () => {
	it("is off by default, turns on from the page, and refuses privileged hooks", async () => {
		expect(isPublicDemo()).toBe(false);
		const g = globalThis as { IS_PUBLIC_DEMO?: unknown };
		g.IS_PUBLIC_DEMO = "true";
		expect(isPublicDemo()).toBe(false); // only the literal true counts
		g.IS_PUBLIC_DEMO = true;
		try {
			expect(isPublicDemo()).toBe(true);
			const pull = privilegedHook("registry.pull", async () => "pulled");
			expect(() => pull()).toThrow(PublicDemoRefusal);
		} finally {
			delete g.IS_PUBLIC_DEMO;
		}
		expect(publicDemoDefine(true)).toEqual({ __TARMAC_PUBLIC_DEMO__: "true" });
	});

	it("guards a whole hook map, keeping names", async () => {
		const hooks = guardPrivilegedHooks({ exportFleet: (n: number) => n * 2, importKey: () => "k" }, () => true);
		expect(() => hooks.exportFleet(2)).toThrowError(/exportFleet/);
		const live = guardPrivilegedHooks({ exportFleet: (n: number) => n * 2 }, () => false);
		expect(live.exportFleet(2)).toBe(4);
	});

	it("adds step-up, Windtunnel and demo badges after the core cells", () => {
		expect(primitiveBadges({ signing: "ECDSA-P256", stepUp: "SIGNED", windtunnel: "DETERMINISTIC", demo: true }).map((b) => [b.label, b.tone])).toEqual([
			["ECDSA-P256", "info"],
			["STEP-UP: SIGNED", "ok"],
			["WINDTUNNEL: DETERMINISTIC", "ok"],
			["DEMO", "info"],
		]);
	});
});
