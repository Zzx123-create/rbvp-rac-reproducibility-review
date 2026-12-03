# ToN_IoT network-flow data used by the risk experiment

## Included file

- `train_test_network.csv`
- Rows: 211,043
- Columns: 44
- SHA-256: `26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974`
- Classes: 50,000 normal; 20,000 each for backdoor, DDoS, DoS,
  injection, password, ransomware, scanning and XSS; 1,043 MITM.

The hash is checked before every trace-driven experiment. The file is the
public ToN_IoT `train_test_network.csv` subset produced from the UNSW Canberra
Cyber Range and IoT Labs testbed. The copy bundled here was obtained from the
Kaggle distribution of the same file; its SHA-256 also matches the public
Hugging Face mirror.

## Authoritative source and citation

- Official project page:
  <https://research.unsw.edu.au/projects/toniot-datasets>
- Dataset paper: A. Alsaedi, N. Moustafa, Z. Tari, A. Mahmood, and A. Anwar,
  "TON_IoT telemetry dataset: a new generation dataset of IoT and IIoT for
  data-driven intrusion detection systems," *IEEE Access*, vol. 8,
  pp. 165130-165150, 2020.
- Convenience mirror used for the included byte-identical CSV:
  <https://www.kaggle.com/datasets/arnobbhowmik/ton-iot-network-dataset>

Use and redistribution remain subject to the dataset creators' terms. The
UNSW page grants perpetual academic/public use and asks commercial users to
contact the dataset author. Cite the dataset paper and the official project
page in publications.

## How this project uses the data

The train/test subset has labels but no original wall-clock timestamp column.
The experiment therefore does **not** claim live factory replay. It performs a
controlled trace injection:

1. rows are assigned in non-overlapping 256-row blocks to a deterministic
   training/calibration partition (about 60%) or replay/evaluation partition
   (about 40%), preventing the same row from serving both roles;
2. a binary random forest is fitted on sampled training blocks, while robust
   normal baselines are calibrated only from training-partition normal flows;
3. each logical one-second monitoring window contains 32 real flow records;
4. the attack interval injects a configured share (default 50%) of real attack
   records into normal records;
5. labels are used to train/evaluate the detector, select attack records and
   mark ground truth, but are never inserted directly into a replay window's
   risk score;
6. risk is computed from connection failures, flow intensity, robust numeric
   drift, categorical surprise, destination fan-out and the detector's
   probability estimate;
7. the resulting risk drives the existing signed PDP-to-PEP RAC state-update
   path.

Because detector probability is averaged over all flows in a window, a 50%
injection with confident per-flow predictions naturally averages near 0.5.
The configuration maps this mean probability to full-scale network severity
(`risk_detector_full_scale_probability=0.5`). This is window-level
calibration, not use of the ground-truth label in the score.

The controlled scheduling and one-second interval are experiment parameters.
The network-flow values themselves come from the public dataset.
