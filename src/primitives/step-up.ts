// SPDX-License-Identifier: Apache-2.0
/**
 * Step-up: WebAuthn passkey counter-signatures for high-risk actions.
 *
 * A Visa says a holder may act; for a high-risk action (privileged tool,
 * egress, host mutation) that is not enough. The human must also approve
 * this exact action with a passkey. The flow is offline end to end:
 *
 *   1. createStepUpChallenge(action)  challenge = SHA-256(canonical({
 *      actionDigest, nonce, exp })), so the assertion is bound to one action
 *      and one short window;
 *   2. the browser runs navigator.credentials.get (requestStepUp);
 *   3. verifyStepUp checks clientData (type, challenge, origin), the
 *      authenticator data (rpIdHash, UP, UV, sign counter) and the ECDSA
 *      P-256 signature over authData || SHA-256(clientDataJSON);
 *   4. the result is a StepUpCounterSignature: the raw assertion plus the
 *      action digest, which an auditor re-verifies later from the passkey's
 *      public key alone (verifyCounterSignature).
 *
 * Only ES256 (COSE -7) passkeys are accepted; the credential's public key
 * is supplied as a JWK by the host from its registration record.
 */

import { base64UrlDecode, base64UrlEncode, canonicalStringify, ECDSA_P256, ES256, jwkThumbprint, publicOnlyJwk, sha256Hex } from "../crypto";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Actions that need a passkey counter-signature on top of a bound Visa. */
export const STEP_UP_ACTIONS: ReadonlySet<string> = new Set(["mcp:privileged", "mcp:egress", "osquery:mutation"]);
export const STEP_UP_DEFAULT_TTL_SEC = 120;

export function requiresStepUp(action: string): boolean {
	return STEP_UP_ACTIONS.has(action);
}

export interface StepUpChallenge {
	readonly actionDigest: string;
	readonly nonce: string;
	readonly exp: number;
	/** base64url(SHA-256(canonical({actionDigest, nonce, exp}))): the WebAuthn challenge. */
	readonly challenge: string;
	readonly rpId: string;
	readonly origin: string;
}

export interface StepUpChallengeOptions {
	readonly rpId: string;
	readonly origin: string;
	readonly ttlSec?: number;
	/** Seconds since epoch; injectable for deterministic tests and replay. */
	readonly now?: number;
	readonly nonce?: string;
}

async function challengeFor(actionDigest: string, nonce: string, exp: number): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", encoder.encode(canonicalStringify({ actionDigest, nonce, exp })));
	return base64UrlEncode(digest);
}

export async function actionDigest(action: unknown): Promise<string> {
	return sha256Hex(canonicalStringify(action));
}

export async function createStepUpChallenge(action: unknown, options: StepUpChallengeOptions): Promise<StepUpChallenge> {
	const now = options.now ?? Math.floor(Date.now() / 1000);
	const exp = now + Math.min(options.ttlSec ?? STEP_UP_DEFAULT_TTL_SEC, 600);
	const nonce = options.nonce ?? base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
	const digest = await actionDigest(action);
	return { actionDigest: digest, nonce, exp, challenge: await challengeFor(digest, nonce, exp), rpId: options.rpId, origin: options.origin };
}

/** The parts of a PublicKeyCredential assertion, base64url-encoded. */
export interface WebAuthnAssertion {
	readonly credentialId: string;
	readonly clientDataJSON: string;
	readonly authenticatorData: string;
	/** DER-encoded ECDSA signature, as WebAuthn returns it. */
	readonly signature: string;
}

export interface PasskeyCredential {
	readonly id: string;
	/** ES256 public key (P-256 JWK) from the registration record. */
	readonly publicKeyJwk: JsonWebKey;
	/** Last sign counter seen for this credential. */
	readonly signCount: number;
}

export interface StepUpCounterSignature {
	readonly v: 1;
	readonly actionDigest: string;
	readonly nonce: string;
	readonly exp: number;
	readonly rpId: string;
	readonly origin: string;
	readonly credentialId: string;
	/** RFC 7638 thumbprint of the passkey's public key. */
	readonly kid: string;
	readonly assertion: WebAuthnAssertion;
	readonly signCount: number;
	readonly userVerified: boolean;
}

export type StepUpCode =
	| "step_up_ok"
	| "credential_mismatch"
	| "client_data_invalid"
	| "challenge_mismatch"
	| "origin_mismatch"
	| "rp_id_mismatch"
	| "user_not_present"
	| "user_not_verified"
	| "sign_count_regressed"
	| "signature_invalid"
	| "challenge_expired"
	| "unsupported_key";

export type StepUpResult =
	| { readonly ok: true; readonly code: "step_up_ok"; readonly counterSignature: StepUpCounterSignature; readonly signCount: number }
	| { readonly ok: false; readonly code: Exclude<StepUpCode, "step_up_ok"> };

/** Converts a DER ECDSA signature (SEQUENCE{INTEGER r, INTEGER s}) to raw r||s (64 bytes for P-256). */
export function derToRawEcdsa(der: Uint8Array, size = 32): Uint8Array<ArrayBuffer> | null {
	let i = 0;
	if (der[i++] !== 0x30) return null;
	let len = der[i++]!;
	if (len & 0x80) {
		const n = len & 0x7f;
		len = 0;
		for (let k = 0; k < n; k++) len = (len << 8) | der[i++]!;
	}
	if (i + len !== der.length) return null;
	const out = new Uint8Array(size * 2);
	for (let part = 0; part < 2; part++) {
		if (der[i++] !== 0x02) return null;
		const l = der[i++]!;
		let int = der.subarray(i, i + l);
		i += l;
		while (int.length > size && int[0] === 0) int = int.subarray(1);
		if (int.length > size || int.length === 0) return null;
		out.set(int, part * size + (size - int.length));
	}
	return i === der.length ? out : null;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
	return diff === 0;
}

interface ParsedAssertion {
	readonly clientData: { type?: unknown; challenge?: unknown; origin?: unknown };
	readonly authData: Uint8Array<ArrayBuffer>;
	readonly flags: number;
	readonly signCount: number;
}

function parseAssertion(a: WebAuthnAssertion): ParsedAssertion | null {
	try {
		const clientData = JSON.parse(decoder.decode(base64UrlDecode(a.clientDataJSON))) as ParsedAssertion["clientData"];
		const authData = base64UrlDecode(a.authenticatorData);
		if (authData.length < 37) return null;
		const signCount = ((authData[33]! << 24) | (authData[34]! << 16) | (authData[35]! << 8) | authData[36]!) >>> 0;
		return { clientData, authData, flags: authData[32]!, signCount };
	} catch {
		return null;
	}
}

async function verifyAssertionSignature(a: WebAuthnAssertion, authData: Uint8Array<ArrayBuffer>, jwk: JsonWebKey): Promise<boolean> {
	const raw = derToRawEcdsa(base64UrlDecode(a.signature));
	if (!raw) return false;
	try {
		const key = await crypto.subtle.importKey("jwk", publicOnlyJwk(jwk), ECDSA_P256, false, ["verify"]);
		const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", base64UrlDecode(a.clientDataJSON)));
		const signed = new Uint8Array(authData.length + clientHash.length);
		signed.set(authData);
		signed.set(clientHash, authData.length);
		return await crypto.subtle.verify(ES256, key, raw, signed);
	} catch {
		return false;
	}
}

export interface VerifyStepUpOptions {
	readonly now?: number;
	/** Default true: require the UV flag (biometric / PIN), not only presence. */
	readonly requireUserVerification?: boolean;
}

type CheckFailure = { readonly ok: false; readonly code: Exclude<StepUpCode, "step_up_ok"> };

/** The checks shared by live verification and later audit re-verification. */
async function checkAssertion(
	expect: { readonly challenge: string; readonly origin: string; readonly rpId: string; readonly exp: number },
	assertion: WebAuthnAssertion,
	publicKeyJwk: JsonWebKey,
	options: VerifyStepUpOptions & { readonly skipClock?: boolean },
): Promise<CheckFailure | { readonly ok: true; readonly parsed: ParsedAssertion }> {
	if (publicKeyJwk.kty !== "EC" || publicKeyJwk.crv !== "P-256") return { ok: false, code: "unsupported_key" };
	const now = options.now ?? Math.floor(Date.now() / 1000);
	if (!options.skipClock && now > expect.exp) return { ok: false, code: "challenge_expired" };
	const parsed = parseAssertion(assertion);
	if (!parsed || parsed.clientData.type !== "webauthn.get") return { ok: false, code: "client_data_invalid" };
	if (parsed.clientData.challenge !== expect.challenge) return { ok: false, code: "challenge_mismatch" };
	if (parsed.clientData.origin !== expect.origin) return { ok: false, code: "origin_mismatch" };
	const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(expect.rpId)));
	if (!equalBytes(parsed.authData.subarray(0, 32), rpHash)) return { ok: false, code: "rp_id_mismatch" };
	if ((parsed.flags & 0x01) === 0) return { ok: false, code: "user_not_present" };
	if ((options.requireUserVerification ?? true) && (parsed.flags & 0x04) === 0) return { ok: false, code: "user_not_verified" };
	if (!(await verifyAssertionSignature(assertion, parsed.authData, publicKeyJwk))) return { ok: false, code: "signature_invalid" };
	return { ok: true, parsed };
}

/**
 * Verifies a passkey assertion against the challenge for one action. On
 * success returns the counter-signature to seal into the decision receipt
 * and the new sign counter the host must persist for the credential.
 */
export async function verifyStepUp(
	challenge: StepUpChallenge,
	assertion: WebAuthnAssertion,
	credential: PasskeyCredential,
	options: VerifyStepUpOptions = {},
): Promise<StepUpResult> {
	if (assertion.credentialId !== credential.id) return { ok: false, code: "credential_mismatch" };
	const expected = await challengeFor(challenge.actionDigest, challenge.nonce, challenge.exp);
	if (expected !== challenge.challenge) return { ok: false, code: "challenge_mismatch" };
	const checked = await checkAssertion(challenge, assertion, credential.publicKeyJwk, options);
	if (!checked.ok) return checked;
	const { signCount, flags } = checked.parsed;
	// Counters of 0/0 mean the authenticator does not count (synced passkeys); otherwise it must advance.
	if (!(signCount === 0 && credential.signCount === 0) && signCount <= credential.signCount) return { ok: false, code: "sign_count_regressed" };
	const counterSignature: StepUpCounterSignature = {
		v: 1,
		actionDigest: challenge.actionDigest,
		nonce: challenge.nonce,
		exp: challenge.exp,
		rpId: challenge.rpId,
		origin: challenge.origin,
		credentialId: credential.id,
		kid: await jwkThumbprint(credential.publicKeyJwk),
		assertion,
		signCount,
		userVerified: (flags & 0x04) !== 0,
	};
	return { ok: true, code: "step_up_ok", counterSignature, signCount };
}

/**
 * Re-verifies a sealed counter-signature offline, for audit: the passkey
 * signed this action digest for this RP and origin. Clock and counter are
 * not rechecked (they were enforced live); `action`, when given, must hash
 * to the sealed digest.
 */
export async function verifyCounterSignature(cs: StepUpCounterSignature, publicKeyJwk: JsonWebKey, action?: unknown): Promise<boolean> {
	if (cs.v !== 1 || cs.kid !== (await jwkThumbprint(publicKeyJwk))) return false;
	if (action !== undefined && (await actionDigest(action)) !== cs.actionDigest) return false;
	const challenge = await challengeFor(cs.actionDigest, cs.nonce, cs.exp);
	const checked = await checkAssertion({ challenge, origin: cs.origin, rpId: cs.rpId, exp: cs.exp }, cs.assertion, publicKeyJwk, {
		skipClock: true,
		requireUserVerification: cs.userVerified,
	});
	return checked.ok;
}

/** Policy input for policies/primitives/step_up.rego. */
export interface StepUpPolicyInput {
	readonly action: string;
	readonly step_up: { readonly verified: boolean; readonly action_bound: boolean; readonly user_verified: boolean };
}

export function stepUpPolicyInput(action: string, result: StepUpResult | null, digest: string | null): StepUpPolicyInput {
	const ok = result?.ok === true;
	return {
		action,
		step_up: {
			verified: ok,
			action_bound: ok && digest !== null && result.counterSignature.actionDigest === digest,
			user_verified: ok && result.counterSignature.userVerified,
		},
	};
}

/** Browser glue: runs navigator.credentials.get for one challenge. Local authenticator only, no network. */
export async function requestStepUp(challenge: StepUpChallenge, allowCredentialIds: readonly string[]): Promise<WebAuthnAssertion> {
	const cred = (await navigator.credentials.get({
		publicKey: {
			challenge: base64UrlDecode(challenge.challenge),
			rpId: challenge.rpId,
			allowCredentials: allowCredentialIds.map((id) => ({ type: "public-key" as const, id: base64UrlDecode(id) })),
			userVerification: "required",
			timeout: Math.max(1, challenge.exp - Math.floor(Date.now() / 1000)) * 1000,
		},
	})) as (Credential & { rawId: ArrayBuffer; response: AuthenticatorAssertionResponse }) | null;
	if (!cred) throw new Error("step-up: no assertion returned");
	return {
		credentialId: base64UrlEncode(cred.rawId),
		clientDataJSON: base64UrlEncode(cred.response.clientDataJSON),
		authenticatorData: base64UrlEncode(cred.response.authenticatorData),
		signature: base64UrlEncode(cred.response.signature),
	};
}
