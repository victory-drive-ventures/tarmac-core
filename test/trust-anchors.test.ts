// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createWasmPolicy } from "../src/index";
import { compileRegoToWasm } from "../src/build/compile";
import { buildCrlLite, crlLiteCheck } from "../src/internal/beacon";
import { decideTrustAnchor, normalizePin, pemToDer, spkiSha256FromCertificate, TrustAnchorPinRegistry } from "../src/primitives/trust-anchors";

const PEM = readFileSync(new URL("./fixtures/loopback-test-cert.crt", import.meta.url), "utf8");
const OPENSSL_PIN = readFileSync(new URL("./fixtures/loopback-test-cert.spki-sha256", import.meta.url), "utf8").trim();

describe("trust-anchor pinning", () => {
	it("extracts the same SPKI hash openssl and node compute", async () => {
		const der = pemToDer(PEM);
		const ours = await spkiSha256FromCertificate(der);
		expect(ours).toBe(OPENSSL_PIN);
		const nodeSpki = new X509Certificate(PEM).publicKey.export({ type: "spki", format: "der" });
		const { createHash } = await import("node:crypto");
		expect(createHash("sha256").update(nodeSpki).digest("hex")).toBe(ours);
		await expect(spkiSha256FromCertificate(new Uint8Array([0x30, 0x82, 0xff]))).rejects.toThrow(/DER/);
		const b64 = Buffer.from(ours, "hex").toString("base64");
		expect(normalizePin(`sha256/${b64}`)).toBe(ours);
		expect(() => normalizePin("abcd")).toThrow();
	});

	it("registry: pinned self-signed loopback passes, an OS-store MITM root does not, CRL-Lite revokes a pin", async () => {
		const reg = new TrustAnchorPinRegistry();
		reg.pin({ service: "native-host", scope: "loopback", port: 47100, pins: [OPENSSL_PIN] });
		const crl = crlLiteCheck(await buildCrlLite({ revoked: [], seq: 1, issuedAt: 0, nextUpdate: 1 }));
		const chain = { channel: "tls" as const, host: "127.0.0.1", leafSpkiSha256: OPENSSL_PIN, rootSpkiSha256: OPENSSL_PIN, rootSource: "pinned" as const };
		expect((await reg.check("native-host", chain, crl)).reason_code).toBe("ca_ok");
		const mitm = "e".repeat(64);
		expect((await reg.check("native-host", { ...chain, leafSpkiSha256: mitm, rootSpkiSha256: mitm, rootSource: "system" }, crl)).reason_code).toBe("ca_unpinned_root");
		expect((await reg.check("native-host", chain, null)).reason_code).toBe("ca_revocation_unchecked");
		const revoked = crlLiteCheck(await buildCrlLite({ revoked: [`spki:${OPENSSL_PIN}`], seq: 2, issuedAt: 0, nextUpdate: 1 }));
		expect((await reg.check("native-host", chain, revoked)).reason_code).toBe("ca_revoked");
		expect((await reg.check("native-host", chain, crl, { kind: "visa", ttlSec: 1200, crlChecked: true, crlFresh: true })).reason_code).toBe("ca_grant_ttl");
		expect((await reg.check("unknown-service", chain, crl)).reason_code).toBe("ca_unknown_scope");
	});

	it("decideTrustAnchor matches the compiled ca_trust_anchors.rego", async () => {
		const c = await compileRegoToWasm({ name: "trust", entrypoint: "tarmac/primitives/trust_anchors/decision", roots: ["policies/primitives"] });
		const p = await createWasmPolicy(c.wasm.slice().buffer, c.entrypoint);
		const A = "a".repeat(64), B = "b".repeat(64), C = "c".repeat(64);
		let seed = 5;
		const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
		const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
		const seen = new Set<string>();
		const cases: unknown[] = [{}, { connection: null }, { connection: { scope: "loopback", host: "127.0.0.1", channel: "stdio" }, crl: { revoked: true } }];
		for (let i = 0; i < 3000; i++)
			cases.push({
				connection: {
					scope: pick(["loopback", "bundle", "enterprise_tls", "x", 1]),
					host: pick(["127.0.0.1", "localhost", "idp.example"]),
					channel: pick(["tls", "stdio", "plain", undefined]),
					leaf_spki_sha256: pick([A, C, "", undefined]),
					root_spki_sha256: pick([A, B, C, undefined]),
					root_source: pick(["pinned", "system", "enterprise", "user", undefined]),
					client_cert_presented: pick([true, false, "true"]),
				},
				pins: pick([[A], [B], [A, B], [], A, ["A".repeat(64)]]),
				require_mtls: pick([true, false]),
				crl: pick([{ checked: true, fresh: true, revoked: false }, { checked: true, fresh: true, revoked: true }, { checked: true, fresh: false }, undefined]),
				grant: pick([undefined, null, { kind: "visa", ttl_sec: 120, crl_checked: true, crl_fresh: true }, { kind: "visa", ttl_sec: 901, crl_checked: true, crl_fresh: true }, { kind: "passport", ttl_sec: 3600, crl_checked: true }, { kind: "x", ttl_sec: "1" }]),
			});
		for (const input of cases) {
			const raw = p.evaluate(input) as unknown;
			const w = (Array.isArray(raw) ? (raw[0] as { result: unknown }).result : raw) as { allow: boolean; reason_code: string };
			const t = decideTrustAnchor(input as never);
			expect({ a: t.allow, r: t.reason_code }, JSON.stringify(input)).toEqual({ a: w.allow, r: w.reason_code });
			seen.add(t.reason_code);
		}
		expect(seen.size).toBe(12);
	});
});
