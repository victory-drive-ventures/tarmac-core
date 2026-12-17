// SPDX-License-Identifier: Apache-2.0
/**
 * @airlock/tarmac -- Tarmac core.
 * Copyright 2026 Victory Drive Ventures LLC. Licensed under the Apache License, Version 2.0.
 *
 * Browser-safe entry point. Build tooling lives at @airlock/tarmac/build,
 * /vite and /esbuild; the worker runtime at @airlock/tarmac/worker; edge
 * middleware at @airlock/tarmac/edge.
 */

export * from "./interfaces";
export * from "./crypto";
export * from "./receipts";
export { MemoryReceiptSink } from "./ledger/memory";
export { OpfsSyncReceiptSink, opfsSyncSupported, LEDGER_FILE } from "./ledger/opfs-sync";
export {
	openAppendLog,
	memoryAppendLog,
	opfsAvailable,
	type AppendLog,
	type AppendLogBackend,
	type OpfsDirectoryLike,
	type OpfsFileHandleLike,
} from "./ledger/append-log";
export { createWasmPolicy, toGateDecision, benchmarkPolicy, LatencyWindow } from "./policy/wasm";
export * from "./connectors";
export { WorkerEnclaveHost } from "./enclave/host";
export { InProcessEnclaveHost, type InProcessOptions } from "./enclave/in-process";
export { createEnclaveRuntime, type EnclaveEnvironment, type EnclaveRuntime, type EnclaveOp } from "./enclave/runtime";
export {
	attachGuestBridge,
	assertSandboxed,
	GUEST_SANDBOX,
	type GuestBridgeOptions,
	type GuestCall,
	type GuestHello,
	type GuestResult,
} from "./enclave/guest";
export { GATE_ENTRYPOINT } from "./enclave/protocol";
export { ISOLATION_HEADERS, HOST_CSP, GUEST_CSP, isolationHeadersFor, renderHeadersFile } from "./isolation/headers";
// Reef / Jetway / Visa primitives (also at @airlock/tarmac/primitives). The
// internal subsystems are subpath-only: @airlock/tarmac/internal/{cove,hangar,flightplan,beacon,tide}
// (hangar includes the Windtunnel replay engine; beacon includes CRL-Lite).
export * from "./primitives";
// 1.7.0: OpenTelemetry-compatible spans, OTLP/JSON export, folded-stack flamegraphs.
export * from "./telemetry/otel";
export * from "./ui/badges";
// IS_PUBLIC_DEMO build/runtime flag and privileged-hook guard.
export * from "./demo";
