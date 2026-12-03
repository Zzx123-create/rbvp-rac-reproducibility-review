# Comment 6 evidence

## NonceMap and λ

The verifier generates a 128-bit random challenge. Application-level NonceMap canonicalizes the input, uses a dedicated domain separator and SHA-256, takes the first ten bytes in unsigned big-endian order, maps zero to one, and passes the decimal encoding to AnonCreds. AnonCreds 0.2.3's decimal nonce parser does not impose this application-level 80-bit choice. The complete session signature and challenge-consumption checks provide separate context authentication and freshness. A malicious holder can sign with its own ephemeral key, so the signature alone does not lift the anonymous proof's nonce-binding strength to 128 bits. Under the ideal-hash model an arbitrary-output collision search takes roughly (2^{40}) evaluations and a fixed-target search roughly (2^{80}). These are generic work factors for this mapping. Applying them to a protocol attack depends on challenge freshness, control of the context, and the remaining verifier and proof checks. The value λ=128 describes the relevant challenge and primitive settings, with the 80-bit proof binding stated explicitly. [Implementation](../prototype/source/src/ssi_rac/core.py#L115), [verification and context handling](../prototype/source/src/ssi_rac/anoncreds_system.py), [source evidence](evidence/nonce80_source_evidence.csv), [AnonCreds 0.2.3 nonce code](https://github.com/anoncreds/anoncreds-rs/blob/v0.2.3/src/data_types/nonce.rs)

## Attribute sweep

| Per-VC schema attributes | Across the three VCs | Disclosed | Undisclosed schema fields |
|---:|---:|---:|---:|
| 8 | 24 | 9 | 15 |
| 16 | 48 | 9 | 39 |
| 32 | 96 | 9 | 87 |
| 64 | 192 | 9 | 183 |
| 120 | 360 | 9 | 351 |

Fig. 2b uses the total over ID, Capability, and Status. The disclosed fields are fixed at 2, 4, and 3, respectively. All three non-revocation subproofs are active. The shared link secret is separate from the schema counts. The sweep does not use numeric predicates. P2's 8-attribute E2 group reuses the 300 formal and 50 warmup RBVP generation and verification observations from E1. [Credential implementation](../prototype/source/src/ssi_rac/anoncreds_system.py), [historical settings](../historical/runner/configs/paper.json), [Pi summary](../experiments/phase2/pi_attribute_scaling_summary.csv)

## Concurrency and P95

The original single-host full-authentication benchmark reports the mean of batch-level P95 values rising from **200.568 ms** at concurrency 1 to **471.452 ms** at 16. The shared PEP RAC gate rises from **0.375 ms** at concurrency 1 to **29.302 ms** at 100. The two paths have different work and batch designs. Each value summarizes a within-batch empirical percentile, averaged over repeated batches. Rising tail latency indicates contention under the tested load. Hard real-time control requires a stated deadline, worst-case latency and scheduling evidence for the target system. P2 local sessions, P3 mTLS sessions, and P5 reauthentication processing and queues have different units of observation. [Historical summary](../historical/results/combined/summary.csv), [analysis code](../historical/runner/src/ssi_rac/analyze.py), [P95 audit](evidence/attribute_and_p95_audit_zh.md)

## Negative-test coverage

The five historical campaigns contain **21 predefined classes × 30 observations × 5 campaigns = 3,150 observations** for `adaptive_pop_dual`. All 3,150 were rejected as expected. The combined CSV also contains comparison variants and records expected acceptances under removed checks. These experiments establish the observed behavior for the specified tests. [Run-level logs and configs](../historical/results), [negative-test source](../historical/runner/src/ssi_rac/experiments.py#L1500), [detailed taxonomy](evidence/negative_test_taxonomy.csv), [ablation audit](evidence/ablation_audit_zh.md)

| Recorded class | Intended enforcement |
|---|---|
| `rbvp_replay` | Consumed verifier challenge |
| `mixed_holder_credentials` | Shared hidden link secret |
| `epk_substitution_and_resign` | Proof-request binding to the session public key |
| `revealed_raw_tamper` | Agreement of revealed raw and encoded values |
| `pid_substitution` | Proof-request binding to the session pseudonym |
| `policy_context_substitution` | Proof-request binding to the authentication context |
| `stolen_token_new_request` | Holder proof-of-possession signature |
| `token_field_tamper` | PDP signature covering the RAC |
| `cross_resource_token` | Authorized resource scope |
| `access_request_replay` | Access-request nonce consumption |
| `expired_token` | RAC expiry check |
| `forged_state_notice` | State-notice signature verification |
| `cross_audience_token_forward` | RAC audience enforcement |
| `request_payload_tamper` | SHA-256 body digest check |
| `signed_state_rollback` | Monotonic state-notice sequence |
| `stale_revocation_state_rollback` | Revocation timestamp freshness at verification |
| `revoked_vc_new_rbvp` | CL non-revocation proof verification |
| `old_token_after_vc_hard_revoke` | RAC registry-version dependency |
| `forged_revocation_state` | Registry snapshot signature verification |
| `signed_revocation_state_rollback` | Snapshot timestamp/version monotonicity |
| `rate_limit_exceeded` | Atomic per-RAC rate accounting |

## Other measured settings

See the [ToN_IoT risk and TTL audit](evidence/risk_parameter_audit_zh.md) for the trace-driven calibration values and their evidence.

The risk thresholds are (0.30, 0.60, 0.80). Paper α=0.4 weights history, corresponding to code `alpha=0.6` for the current observation. For permitted risks, TTL is `round(5 + 55 * (1 - risk)**2)` seconds. High and severe risk do not issue a RAC. The ToN_IoT replay configuration records feature weights, fixed features and window settings. P4 starts with an already assessed risk event and does not time the detector. P5 tests 10, 50 and 100 logical holders on one physical Pi. Backoff reduced short-window authentication arrivals, with lower on-time availability and longer recovery in the tested setup. A gateway peak-CPU reduction was not established. [Risk settings](../prototype/source/configs/paper.json), [risk implementation](../prototype/source/src/ssi_rac/risk.py), [full parameter audit](evidence/all_experiment_config_audit.csv), [P4](../experiments/phase4), [P5](../experiments/phase5)
