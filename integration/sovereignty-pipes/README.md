# Sovereignty Company Pipes — Parallel-12 Integration Contract

This document is the human-readable projection of the canonical [Genesis company-pipes manifest](https://github.com/AppelJr/Genesis/blob/main/integration/sovereignty-pipes/company-pipes.json). The registry mirror is synchronized by [Sovereignty-AI-Gate PR #11](https://github.com/AppelJr/Sovereignty-AI-Gate/pull/11).

## Topology

Parallel-12 is a shared, fault-tolerant dependency graph containing twelve repository/service participants. The twelve repositories are graph nodes, not twelve independent execution lanes and not one pipeline per repository. A task invokes only the agents, services, and providers required by its approved scope. Unneeded participants remain inactive; component failures are isolated and must not silently widen scope or authority.

## Provider adapters

The canonical contract defines four provider lanes:

| Lane | Provider | Current binding state |
|---|---|---|
| `pipe-01` | OpenAI / GPT | Driver present; not bound to DevAssist420 |
| `pipe-02` | Anthropic / Claude | Driver present; not bound to DevAssist420 |
| `pipe-03` | xAI / Grok | Driver present; not bound to DevAssist420 |
| `pipe-04` | Local | Loopback adapter present; runtime configuration required |

Each enabled provider has an isolated adapter, credential scope, memory namespace, and evidence stream. Unconfigured providers are absent from the enabled registry. Provider selection is task-scoped; the existence of a driver does not prove that it is connected or callable.

## Authority and execution boundaries

- **Human Owner** remains the root decision authority.
- **Genesis** supplies immutable task envelopes and route proposals; its route is advisory and does not grant authority.
- **GateOne** is the sole final task-bound authorization decision and signed receipt issuer.
- **Sovereignty-AI-Gate** consumes GateOne receipts and enforces local policy/capability scope. It cannot mint or widen authority.
- **DevAssist420** coordinates, translates, and dispatches approved work. It has no authority to authorize.
- **Sovereignty-Risk-Engine-Runtime-Assurance** supplies typed risk-assessment evidence only; it cannot grant or dispatch.
- **Sovereignty AI Studio** is a read-only integration dashboard and registry projection.
- **GitSovereign** provides governed repository operations and repository-integrity evidence.
- **NeuralScene-iOS** is the native client/visual interaction surface; a core Python/Rust CI pass is not a native iOS build.
- **every-cloud-for-everyone** provides client-side encryption and cloud-sealing components.
- **ISO-UNC-AI** provides independent validation and compliance evidence.
- **mldsa-native** supplies the native ML-DSA primitive and remains read-only with respect to its upstream source.

## Evidence and network policy

- SCAR records append-only operational evidence. Its hash-chain integrity is not a substitute for a verified signature or external checkpoint.
- ULPA records provider invocation/accounting separately from SCAR; it is not an authority gate.
- The watchdog is an independent, read-only integrity/health monitor.
- LOCAL is the default runtime mode. HYBRID and ONLINE require explicit owner-approved policy and per-provider egress allowlists.
- A provider invocation is not considered verified merely because its adapter exists, a workflow passes, or a route is listed.

## Activation state

The canonical manifest remains **INTEGRATION_CONTRACT_ONLY_UNTIL_RUNTIME_BINDING_AND_TEST_RECEIPTS**. Open PRs, source code, and CI results are evidence inputs—not proof of production runtime connectivity. Each adapter remains fail-closed until its task-bound authorization, credential isolation, egress policy, runtime tests, and SCAR receipt are verified. No merge or deployment authorization is implied by this document.
