# RBVP-RAC reproducibility artifact

This private review artifact accompanies the V4.1.0 RBVP-RAC evaluation. It contains the original protocol source and experiment configurations, five historical campaigns, and the supplemental Raspberry Pi experiments. It also includes measurements that failed, timed out, or fell outside a nominal threshold.

| What to inspect | Location |
|---|---|
| NonceMap, attribute counts, tail latency, and 21 negative tests | [Comment 6 evidence](docs/comment6.md) |
| Pinned prototype, dependency versions, data integrity | [Source identity](docs/source_identity.json), [provenance](docs/provenance.csv), [SHA-256 inventory](SHA256SUMS), [dependencies](prototype/source/requirements.txt) |
| Historical runner, five configurations and benchmark results | [Runner](historical/runner), [campaigns and combined results](historical/results), [ToN_IoT replay results](historical/trace_replay) |
| P1 Raspberry Pi compatibility and functional tests | [P1](experiments/phase1), [smoke-test runner](prototype/pi_phase1.py) |
| P2 Raspberry Pi component, attribute, and session benchmarks | [P2](experiments/phase2), [acquisition inputs](acquisition/phase2) |
| P3 dual-host cold and warm mTLS sessions | [P3](experiments/phase3), [acquisition inputs](acquisition/phase3) |
| P4 authorization exposure windows | [P4](experiments/phase4), [event streams](acquisition/phase4) |
| P5 revocation-triggered reauthentication and availability | [P5](experiments/phase5), [event streams](acquisition/phase5) |
| Recompute and replay commands | [Reproduction notes](docs/reproduce.md) |

Verify the artifact and check the main raw-data counts with standard Python:

```text
python -B tools/verify_artifact.py
```

Result files include campaign configurations, environment records, raw observations, summaries, and execution logs. File-level provenance identifies byte-preserved originals, redacted copies, and replay adapters. The package excludes the manuscript, personal host details, SSH/TLS keys, and generated credential secrets. Set up fresh, synthetic lab identities for a hardware replay. Obtain third-party ToN_IoT traces separately from the [official dataset project](https://research.unsw.edu.au/projects/toniot-datasets).

Use the artifact for manuscript review. Keep repository access restricted while the manuscript is under review.
