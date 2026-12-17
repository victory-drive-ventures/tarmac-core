# @airlock/tarmac

An in-tab enclave substrate for agent tool calls. A dedicated Web Worker holds a
non-extractable ECDSA P-256 signing key, a compiled Rego→WebAssembly policy and an
append-only, hash-chained receipt log in the Origin Private File System. The page that
hosts an agent proposes a call and gets back a sealed decision; it never holds the key
or the log.

Patent pending.

This repository is the Apache-2.0 core of Tarmac, an open-core product. Commercial components are
licensed separately and are not included here.

- `WorkerEnclaveHost`: the in-tab enclave (worker, OPFS receipts, IndexedDB key).
- `InProcessEnclaveHost`, `createEnclaveRuntime`: the same gate without a worker (Node,
  tests, tabs without worker support).
- `createWasmPolicy`, `compileRegoToWasm` (`@airlock/tarmac/build`): policy loading
  and build-time compilation.
- `openAppendLog`, `canonicalStringify`, `sha256Hex`, `jwkThumbprint`: building blocks
  for protocols layered on top.

The gate fails closed: an unmapped capability is denied, a privileged one needs step-up,
and untrusted lineage never reaches a sink. The runtime makes no network calls (only
`src/build` touches the filesystem, at build time).

## Primitives (1.2.0, `@airlock/tarmac/primitives`)

- **Reef** (`stampReef`, `evaluateReef`): pre-ingress taint provenance. Every payload is
  stamped `untrusted/external` or `trusted/internal` with a signed, hash-linked lineage.
  Unstamped, unpinned or orphaned lineage evaluates as untrusted.
- **Jetway** (`validateJetwayFrame`, `admitJetway`, `jetwayExecute`): schema-validated
  request/response frames for tool calls. A frame runs only with a single-use admission
  that needs a DPoP-bound Visa in scope and a Reef evaluation. The compiled
  `policies/primitives/jetway_admission.rego` (entrypoint `tarmac/primitives/jetway/decision`)
  can be supplied as a second, restrict-only check; a test pins it to `decideJetway`.
- **Visa** (`issueVisa`, `createDpopProof`, `presentVisa`): short-lived JIT capability
  tokens (ES256 compact JWS, at most 900 s) bound by `cnf.jkt` to the holder's
  non-extractable P-256 key. Each call needs a fresh RFC 9449 DPoP proof with a
  replay-checked `jti`, the request's `htm`/`htu`, and an `ath` bound to the token.
- `EgressCircuitBreaker`: per-destination token bucket with a CLOSED/OPEN/HALF_OPEN
  breaker on an injected clock.
- `openTaintedMemory`: agent memory partitioned by (session, taint). There are no
  cross-session reads, and taint can only be demoted, never promoted.
- `merkleRoot`, `merkleProof`, `verifyMerkleProof`: RFC 9162-style domain-separated
  tree. A proof is pinned to its leaf position.

### One tool call, end to end

1. **Ingress (Reef).** Content entering the tab (a page, a search result, tool output) is
   stamped with `stampReef` before the agent sees it. Derived data names its parents, so
   lineage is a signed hash DAG.
2. **Capability (Visa).** An issuer mints a scoped Visa with `issueVisa`, bound to the
   holder's non-extractable DPoP key. For each call the holder signs a fresh proof with
   `createDpopProof` for that method and URI.
3. **Admission (Jetway).** The agent sends a `jetway.request` frame. `admitJetway`
   validates the frame, calls `presentVisa` (DPoP binding, `ath`, `jti` replay) and
   `evaluateReef` over the argument lineage, and denies any untrusted lineage that
   would reach a write, egress or privileged class. It then mints a single-use admission
   for that frame id. If the compiled `jetway_admission.rego` is supplied, it can only
   tighten that result.
4. **Execution and egress.** The tool runs only through `jetwayExecute(frame,
   admission)`. Jetway does not throttle on its own: the host wraps outbound
   destinations in an `EgressCircuitBreaker` (token bucket plus CLOSED/OPEN/HALF_OPEN on
   an injected clock, so audit replays reproduce its verdicts).
5. **Memory hygiene.** Anything the agent keeps goes through `openTaintedMemory` on
   `cove`'s `covePartitionBackend`, one OPFS log per (session, taint) partition.
   Untrusted data can't be read back through a trusted handle, and no session reads
   another's partition.
6. **Evidence.** Each decision is a signed, hash-chained receipt in `cove`. `tide`
   cuts the ledger into signed, Merkle-committed segments for any external verifier,
   and `hangar` replays a chain against the compiled policy offline.

## Internal subsystems (`@airlock/tarmac/internal/*`)

| Subsystem | What it does |
|---|---|
| `cove` | Append-only, hash-chained, signed OPFS ledger that is re-verified on open; non-extractable key custody (IndexedDB structured clone); one OPFS log per (session, taint) partition |
| `hangar` | Offline table-driven policy cases and deterministic audit replay of a receipt chain against compiled Rego. **Tarmac Windtunnel** (1.3.0): what-if replay of a candidate policy against a verified chain in a WebWorker (`installWindtunnelWorker` / `runWindtunnel`), classifying each flip as tightened, loosened or recoded; the report carries its own SHA-256, so two runs compare byte for byte |
| `flightplan` | Parser, ES256 verifier (parse, schema, trust, signature, digest, cohort) and enclave hot-swap stager for signed `tarmac.policy-bundle/v1` Wasm bundles |
| `beacon` | Stateless poller for a static edge (`index.json` plus immutable bundles). The host supplies the transport, so core makes no network calls. **CRL-Lite** (1.3.0): signed, offline Bloom-filter revocation list (`crl-lite.json`) with a known-valid exception layer, monotonic `seq` (no rollback) and fail-closed freshness |
| `tide` | Rolling compaction plan and signed, Merkle-committed `tarmac.tide-bundle/v1` receipt segments that link across compactions |

## Hardening (1.3.0)

- **Step-up** (`primitives/step-up.ts`): WebAuthn passkey counter-signatures for
  high-risk actions (`mcp:privileged`, `mcp:egress`, `osquery:mutation`). The challenge
  hashes the canonical action, so an assertion approves one action only. `verifyStepUp`
  checks clientData, rpIdHash, UP+UV, the sign counter and the ES256 signature;
  `verifyCounterSignature` re-checks a sealed counter-signature offline for audit.
  `policies/primitives/step_up.rego` states the same rule in Rego.
- **`IS_PUBLIC_DEMO`** (`demo.ts`): one source of truth for static Wasm edge sandboxes,
  set at build time (`publicDemoDefine(true)` as a bundler define) or by the page
  (`globalThis.IS_PUBLIC_DEMO = true`). It can only be switched on. `privilegedHook` /
  `guardPrivilegedHooks` make every privileged hook throw `PublicDemoRefusal` in a demo.

## Receipts, exfiltration and cross-tab ledgers (1.4.0)

- **DSSE / in-toto** (`primitives/dsse.ts`): in-toto Statement v1 in a DSSE v1 envelope
  (PAE, base64 payload, `keyid`), plus a PEP 740 attestation object (`toPep740`). No
  cipher-suite agility: each trusted key pins one alg, `ES256` or the hybrid upgrade hook
  `ES256+ML-DSA-65`, and the envelope cannot choose. The hybrid needs a host-supplied
  ML-DSA-65 verifier and fails closed without one. Each signature carries a
  `revocation_epoch`; signatures below a key's minimum epoch are refused.
- **FlightRecorder** (`primitives/flight-recorder.ts`): a per-session breaker for slow-drip
  exfiltration. It counts cumulative egress bytes (window and session), the number of
  high-entropy payloads (Shannon bits/byte), and, if configured, any egress after the
  session has read untrusted context. A tripped session stays tripped until reset.
- **Cross-tab cove leader** (`internal/cove/leader.ts`): `openCrossTabLedger` elects one
  writer per ledger with a Web Lock (`navigator.locks`). Other tabs forward appends over a
  `BroadcastChannel`, so two tabs can never fork the hash chain. A hand-off re-sends
  pending appends, and the new leader de-duplicates them by request id.

## Runtime router (`packages/runtime-router`, 1.1.0)

The router picks a local model for the hardware and never sends anything off the
device itself.

- `config/models.manifest.json`: four tiers. `tier_1_edge` is at most 16 GB RAM, at most
  9B active parameters, 11.2 GB safe headroom (70%) and a 40 GB free-SSD floor.
  `tier_2_mid` is 32–48 GB, `tier_3_pro` is 64–128 GB unified memory, and `tier_4_vpc` is
  an enterprise VPC that only an operator can turn on. Every model ships with
  `sha256: null`, `oms_bundle: null` and (unless known) `license: null`, and cannot load
  until someone pins the digest of the exact weights, checks their OpenSSF Model Signing
  bundle and records a license. `license_allowlist` admits Apache-2.0 and MIT by default;
  each tier lists its allowed quantizations (`Q4_K_M` on edge, up to `Q8_0` on pro,
  `q4f16_1` for WebLLM).
- `scripts/probe-device.ps1` / `scripts/probe-device.sh` (repo root) read RAM, free SSD
  space and the GPU, then write `state/device-profile.json` (git-ignored; `-OutFile` /
  second argument to write elsewhere). The profile includes `llama-server` flags bound to
  `127.0.0.1`: `--cache-type-k q8_0`, `--n-gpu-layers all`, `--flash-attn on` on Metal/CUDA
  (`auto` on Vulkan), and `trust_remote_code: false`.
- `src/launcher.ts` (1.1.0): `planLaunch(manifest, profile, model, {launcher})` builds a
  llama.cpp, Ollama or vLLM launch for the device. Apple Silicon gets Metal with every layer
  offloaded and Flash Attention on; Windows gets CUDA or Vulkan (a DirectML-only GPU is
  planned on the Vulkan build, since llama.cpp has no DirectML backend); CPU-only gets no
  offload and FA off. Context, `--batch-size` / `--ubatch-size` scale with the 70% headroom
  (16K/1024/256 under 12 GB up to 128K/8192/2048), the K cache is always `q8_0` and the V
  cache is quantized below 32 GB headroom when FA is on. vLLM is planned only on Linux GPUs.
  `validateLaunchPlan` refuses any bind other than exactly `127.0.0.1` (wildcards, `::`,
  comma lists, `--host=…`, a missing bind, `OLLAMA_HOST`), any trust-remote-code switch and
  ports outside the allow-list. The plan does not spawn anything; the host does.
- `src/webgpu-probe.ts` asks the WebGPU adapter for storage buffers of up to 1 GiB.
- `src/loopback-client.ts`: `LoopbackInferenceClient` only accepts
  `http://127.0.0.1:<allowed port>`. It refuses `localhost`, `169.254.169.254`, `.local` and
  `.internal`, and makes requests through a transport the host injects.
- `src/webllm-enclave-worker.ts`: `WebLLMEnclaveWorker` checks every weight shard against the
  pinned SHA-256 (SRI) before it hands anything to the engine the host injects. It can also
  bind a WebAuthn/TPM attestation quote to the model digest and a nonce.
- `policy/model_router.rego`: `route_decision` (tier, parameter cap, endpoint, pin, SRI,
  license) and `checker_decision`; `launcher_decision` is the Rego twin of
  `validateLaunchPlan`. The checker rule stops one model family (Gemma 4, Qwen 4,
  Granite 4.2, …) from both writing a patch and validating it.
- Semgrep `runtime-router-no-external-egress` forbids fetch/socket calls, network and
  ML-library imports, and any URL literal other than `http://127.0.0.1` in the router.

## Replay and blast radius (1.6.0)

- `internal/hangar/replayer.ts`: `OpfsEventHistoryReplayer` records each tool step to the signed
  Cove ledger as `session.step.scheduled` then `session.step.completed`, keyed by
  `stepKey(session, index, tool, args)`. After a crash it rebuilds the session from the verified
  chain, returns recorded results without re-running them, refuses a scheduled-but-not-completed
  mutating step (`InDoubtStepError`) unless the host resolves it, and throws
  `NonDeterminismError` when replayed code asks for a different step. `checkpoint()` starts a new
  epoch (Continue-As-New) carrying only a digest of the state forward.
- `packages/blast-radius` (`@airlock/tarmac-blast-radius`): a dependency-free import lexer builds a
  file dependency graph with compliance markings (`@compliance` tags or path rules).
  `analyzeImpact` returns the edited files' transitive dependents, the markings they reach and a
  `graph_sha256`, in the shape a transitive-impact gate consumes. Two engines give identical
  answers: an in-memory one and a DuckDB-WASM one (`nodes`, `edges`, `compliance_tags`, recursive
  CTEs; `@duckdb/duckdb-wasm` 1.32.0 is a pinned devDependency loaded only through the
  `./node` entry). `blast-radius-zero-compute` keeps the package free of network, process and
  model-runtime calls.

## Telemetry (1.7.0)

- **Spans** (`src/telemetry/otel.ts`): `SpanRecorder` records OpenTelemetry-compatible spans for
  Rego evaluation, DOM mutation bursts and token burn. Attributes are allowlisted by key and
  type-checked by value; free-form strings (prompts, emails, record ids) are dropped and
  counted, never stored. `toOtlpJson` builds an OTLP/JSON `ExportTraceServiceRequest`; the
  host decides whether it goes anywhere. `foldedStacks` / `flamegraphTree` turn spans into
  self-time flamegraphs, and `latencySummary` gives p50/p95/p99 per span name.

## Ledger compaction and storage budgets (1.8.0)

- `verifyCoveEntries(entries, anchor)` and `openCoveLedger(log, identity, now, { anchor })`
  accept a ledger whose earlier entries were archived: the retained tail starts at
  `anchor.seq + 1` and its first entry must link to `anchor.hash`. Take the anchor from a
  verified archive, never from the retained file. Without an anchor nothing changes.
- `planStorageCompaction({ ledgerBytes, diskFreeBytes }, budget)` in `internal/tide` decides
  whether to compact before more inference. Defaults (`DEFAULT_STORAGE_BUDGET`): a 512 GB
  device, a 40 GB free-space floor and a 256 MiB live-ledger cap. A ledger over its cap asks
  for compaction; a disk below the floor also blocks inference until a fresh reading is back
  in budget; an invalid reading fails closed.

## Quorum custody, supply-chain perimeter, irreversibility (1.10.0)

- **2-of-3 quorum custody** (`internal/cove/quorum-custody.ts`, `policies/primitives/quorum.rego`):
  three keys, one per role: a roaming security key (`hardware`), the endpoint's non-extractable
  platform key (`tpm`) and an offline `recovery` key. Routine signing needs `hardware` + `tpm`. A
  rotation needs two roles other than the one being replaced, so a lost key never approves its own
  replacement. Rotations are quorum-signed in-toto statements that name the previous set's digest;
  `verifyCustodyChain` walks them, and anything signed at epoch N still verifies against set N, so
  the receipt chain continues across a lost key. Each signature is checked against exactly one
  pinned key with its pinned alg (`ES256` or `ES256+ML-DSA-65`); nothing is negotiated.
- **Supply-chain perimeter** (`policies/supply/supply_chain_slsa.rego`, entrypoint
  `tarmac/supply/slsa/decision`): a dependency, MCP server or model weight needs verified SLSA
  Build L3 provenance naming its exact digest, no VEX statement marking an exploited vulnerability
  as affecting it, and a 30-day cooling period. A user-verified hardware-key override bound to the
  digest can waive the cooling period, missing L3 provenance and non-exploited affected /
  under-investigation statements; it never waives a provenance digest mismatch or an exploited,
  affected vulnerability. The host verifies provenance and VEX signatures before the policy runs.
- **Consortium directory + irreversibility** (`internal/beacon/consortium-directory.ts`,
  `policies/primitives/egress_irreversibility.rego`): a signed, versioned, age-bounded directory of
  verified and revoked recipients (domains, HTTPS webhooks, mailboxes; revoked wins). A reversible
  draft passes; an irreversible external commit leaving loopback needs a verified recipient, a
  side-by-side confirmation diff the operator acknowledged, and a per-category minimum dwell (wire
  transfer 30 s, bulk delete 20 s, production deploy 15 s, external email 10 s). The protocol
  layer's risk-scaled escalation dwell applies on top. `decideEgress` is the Wasm-pinned mirror.
- **Dependency checksum lock** (`vendor-lock.sha256.json`, `npm run vendor:lock` /
  `npm run vendor:check`): a SHA-256 of every installed production package's files plus the
  lockfile digest; `--check` fails on drift. It pins what is installed; it does not copy
  dependencies into the repo. The lockfile digest covers dependency entries only.
- Policy packs compile with `opa build -t wasm` (`src/build`): OPA's own Wasm ABI, evaluated
  in-process. That is not WASI, and nothing here claims WASI.

## Trust-anchor pinning (1.11.0)

`TrustAnchorPinRegistry` (`src/primitives/trust-anchors.ts`) pins SubjectPublicKeyInfo SHA-256 digests
(RFC 7469 style) for three scopes: loopback services, signed bundles and enterprise TLS / mTLS.
`spkiSha256FromCertificate` extracts the SPKI from DER with a minimal parser (checked against OpenSSL
and Node's X509 in `test/trust-anchors.test.ts`). `policies/primitives/ca_trust_anchors.rego`
(`tarmac/primitives/trust_anchors/decision`) refuses unpinned roots and leaves, TLS-intercepting roots,
plaintext, non-loopback stdio, missing mTLS and unchecked or positive CRL-Lite revocation, and pairs
Passport / Visa grants with a revocation check and their TTL caps (Visa <= 900 s, Passport <= 3600 s).
The registry's `check` mirrors the Rego (fuzz parity over all 12 reason codes).


## Policy-adherence proofs (1.12.0)

`PrivacyPreservingComplianceProver` (`src/primitives/compliance-proof.ts`) verifies a receipt chain
slice, commits to every receipt through a salted SHA-256 Merkle tree (fresh 256-bit salt per leaf over
`{seq, receiptHash, policySha256, decision, reasonCode}`) and signs a DSSE / in-toto
`PolicyAdherenceProofEnvelope` (predicate `https://tarmac.dev/attestation/policy-adherence/v1`) with the
chain head, policy digests in force and decision counts. `verifyPolicyAdherenceProof` checks it with no
receipts; `open(i)` / `verifyAdherenceOpening` disclose one leaf with an inclusion proof. This is a salted
Merkle commitment, not a zero-knowledge proof: counts are the signer's assertion after verifying the
chain, and the predicate says `zero_knowledge: false`.
## Layer mapping (OSI) and diagram

| OSI layer | What this package enforces | Where |
|---|---|---|
| 7 Application | single-use Jetway admission, Visa scope, WebAuthn step-up | `src/primitives/` |
| 6 Presentation | `canonicalStringify`, Reef taint labels, DSSE / PEP 740 receipts, per-key pinned algorithms | `reef.ts`, `dsse.ts` |
| 5 Session | idempotent replay, Continue-As-New, cross-tab single writer | `internal/hangar`, `internal/cove` |
| 4 / 3 | SPKI pinning for loopback, bundle and enterprise mTLS anchors (`ca_trust_anchors.rego`); loopback-only model router (refuses non-loopback and metadata hosts), per-destination egress breaker | `packages/runtime-router`, `egress-breaker.ts` |

Visas default to 120 s and never exceed 900 s; CRL-Lite revocation is checked offline.

## Shared guardrails and UI

- `semgrep/primitives.yml` (export `@airlock/tarmac/semgrep/primitives.yml`): Jetway
  execution only after `admitJetway`, no forged admissions, no Visa without DPoP, no
  hard-coded trusted lineage, cove's OPFS chokepoint and no cross-partition access, and
  no telemetry SDKs or `sendBeacon`. Since 1.3.0 also: no step-up UV downgrade, CRL-Lite
  checks only after verification, no network I/O in licence code (offline licence checks
  only), and no way to switch `IS_PUBLIC_DEMO` off or bypass its hook guard.
- `ui/control-plane.css` and `primitiveBadges`/`primitiveStrip`: the dark slate
  control-plane design system and its deterministic badge labels (`ECDSA-P256`,
  `TAINT: CLEAN|EXTERNAL`, `VISA: ACTIVE`, `DPOP: BOUND`, …). The strip owns the Reef,
  Jetway and Visa cells; a layer built on top appends its own status cells through the
  `extensions` argument (`StripExtension`), which core renders without naming.

**Tier: open source.** Copyright 2026 Victory Drive Ventures LLC. Licensed under the
Apache License, Version 2.0 (`LICENSE`, `NOTICE`).