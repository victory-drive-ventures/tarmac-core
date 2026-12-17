// SPDX-License-Identifier: Apache-2.0
/**
 * The three top-level primitives and their supporting middleware:
 *
 *   Reef     pre-ingress taint provenance (signed lineage)
 *   Jetway   schema-validated tool-invocation frames, admitted only with
 *            a DPoP-bound Visa and a Reef evaluation
 *   Visa     ephemeral JIT capability tokens, DPoP sender-constrained
 *
 * plus a stateful egress circuit breaker, taint-tagged memory hygiene,
 * WebAuthn passkey step-up counter-signatures for high-risk actions, and
 * the Merkle tree used by selective-disclosure receipts and tide.
 */

export * from "./merkle";
export * from "./reef";
export * from "./visa";
export * from "./jetway";
export * from "./egress-breaker";
export * from "./memory-hygiene";
export * from "./step-up";
export * from "./dsse";
export * from "./flight-recorder";
export * from "./trust-anchors";
export * from "./compliance-proof";
