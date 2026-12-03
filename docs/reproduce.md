# Reproduction notes

Use fresh output directories for new runs. The baseline prototype is V4.1.0. The Raspberry Pi ran Debian 12 AArch64, Python 3.11.2, AnonCreds 0.2.3, and Cryptography 46.0.3. See each environment record for host-specific versions. Only the replay adapters' manifest pins and lab-specific settings were changed for this package. The archived runs retain the original manifest identifier and measurements. The historical benchmark checkout matches the pinned core modules. No immutable source manifest was recorded by those historical campaigns.

## Verify and regenerate from captured data

Run from the repository root with Python 3.11 or 3.12. Install the pinned analysis dependencies in a dedicated environment. Use the same interpreter for every command.

```text
python -B tools/verify_artifact.py
python -m pip install -r prototype/source/requirements.txt
python experiments/phase2/reproducibility/phase2_report.py acquisition/phase2 rerun/phase2-analysis
python experiments/phase3/reproducibility/analyze_phase3.py acquisition/phase3 rerun/phase3-analysis
python experiments/phase4/reproducibility/analyze_exposure.py acquisition/phase4 rerun/phase4-analysis
python experiments/phase4/reproducibility/report_exposure.py acquisition/phase4 rerun/phase4-analysis
python experiments/phase5/reproducibility/analyze_phase5.py acquisition/phase5/actual_02 rerun/phase5-analysis --prior acquisition/phase5/actual_01
python experiments/phase5/reproducibility/report_phase5.py rerun/phase5-analysis
python tools/plot_session_comparison.py --output-dir rerun/figures
```

The P2 and P3 session summaries, P4 exposure metrics and bound classifications, and P5 scale, frequency and mitigation summaries were regenerated from the packaged acquisition records and matched the archived CSVs. P4's event export can differ in nested host metadata because the published tables and acquisition records are redacted separately. P5's archived functional report includes counts computed from private generated credentials. Those aggregate counts are included in [phase5_functional_tests.json](../experiments/phase5/phase5_functional_tests.json). A replay on the supplied event stream cannot rederive counts that require the excluded fixture material. Hardware replay was not repeated for this release.

## Replay on a test platform

**Historical prototype.** In `historical/runner`, use `python run_experiment.py --config ../results/configs/paper_run_01.json --output ../../rerun/historical-01`, then `python analyze_results.py --input ../../rerun/historical-01/raw_metrics.csv --output ../../rerun/historical-plots`. Repeat with the five saved configurations and separate outputs. For the ToN_IoT version, obtain and check `train_test_network.csv` using [the original data notes](../prototype/source/data/ton_iot/README.md). Place it under `prototype/source/data/ton_iot/`. From `prototype/source`, use `python run_experiment.py --config configs/paper.json --suites risk risk_loop --output ../../rerun/ton-iot`. The time axis consists of controlled monitoring windows. The source dataset has no original wall-clock timestamps for these windows.

**P1–P2.** On the Pi, use a copy of the `prototype` directory and run `bash phase1_on_pi.sh /path/to/venv/bin/python` inside it. In a separate empty output directory on the Pi, use `/path/to/venv/bin/python /path/to/repo/experiments/phase2/reproducibility/phase2.py --base /path/to/prototype`. The P2 report script accepts that acquisition directory. P2 requires the real AArch64 runtime and checks disk headroom.

**P3.** Use Windows for the Gateway and Registry, and a Pi for the holder. Copy `experiments/phase3/reproducibility` to a unique Pi directory named `phase3_YYYYMMDD_XXXXXX` under the Pi lab base. On Windows, the same source offers `windows_phase3.ps1` or the three `phase3.py --base prototype` subcommands below. Set the isolated lab's Windows IPv4 address and allow the Pi to reach port 19443. Keep Registry on loopback.

```text
python experiments/phase3/reproducibility/phase3.py --base prototype provision --lab private_lab --host WIN_IPV4
python experiments/phase3/reproducibility/phase3.py --base prototype registry --lab private_lab
python experiments/phase3/reproducibility/phase3.py --base prototype gateway --lab private_lab --listen WIN_IPV4:19443
```

Privately stage `fixture/public/*` into `public/` on the Pi and the generated `fixture/holders/0.json` as `holder.json`. Copy only the CA certificate and the Pi holder's own certificate/key from `private_lab/tls` to `tls/` on the Pi. Keep those files access restricted. Copy `client_config.example.json` as `client_config.json` on the Pi, set the two addresses and leave certificate validation enabled. From the Pi P3 directory, use `/path/to/venv/bin/python phase3.py --base /path/to/prototype run --config client_config.json --output /path/to/new-results --mode pilot`; after verification switch to `formal` with another empty output location. The cold/warm timing boundaries are recorded in [the P3 configuration](../experiments/phase3/network_config.json).

**P4–P5.** Configure `RBVP_WIN_IPV4`, `RBVP_PI_IPV4`, `RBVP_PI_USER`, `RBVP_PI_BASE`, and `RBVP_PI_HOST_FINGERPRINT` on Windows. Set the fingerprint from a trusted copy of the Pi ED25519 public host key, measured using `ssh-keygen -lf`. The Pi lab base should use a shell-safe path with no spaces and contain `.venv/bin/python`. Supply a separate authorized SSH identity and validated `known_hosts` file. Stop the P3 listeners before replaying these phases. For `--p3-deployment`, prepare a private JSON file with `remote_directory` pointing to the verified Pi P3 directory.

```text
python experiments/phase4/reproducibility/run_exposure.py --source prototype --p3 experiments/phase3/reproducibility --p3-published experiments/phase3/reproducibility --p3-deployment P3_DEPLOYMENT_JSON --key SSH_IDENTITY --known KNOWN_HOSTS --pi-source PI_PROTOTYPE_DIR --run-root P4_NEW_RUN_DIR --mode auto
python experiments/phase5/reproducibility/run_phase5.py --source prototype --p3 experiments/phase3/reproducibility --p3-published experiments/phase3/reproducibility --p3-deployment P3_DEPLOYMENT_JSON --p4 experiments/phase4/reproducibility --p4-parent LOCAL_P4_REPLAY_EVIDENCE --key SSH_IDENTITY --known KNOWN_HOSTS --pi-source PI_PROTOTYPE_DIR --run-root P5_NEW_RUN_DIR --mode auto
```

Construct `LOCAL_P4_REPLAY_EVIDENCE` by copying the packaged phase4 checksum file and placing the new P4 analysis' `phase4_environment.json` alongside it. The P5 coordinator verifies the P4 wrapper files and Pi holder files and discovers the live P4 staging directory from that environment record. Run `--mode pilot` for a preflight only. Acquisition and output directories contain private material during replay. Review and sanitize before sharing them.
