"""Trace-driven runtime-risk input based on the ToN_IoT network-flow dataset.

The public ``train_test_network.csv`` subset does not contain wall-clock
timestamps.  Consequently, this module performs a controlled *trace
injection*: real labelled flow records are placed into fixed-size logical
monitoring windows.  Labels select attack records and provide ground truth;
they are never used when computing the risk features.
"""

from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Mapping

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from .risk import RiskFeatures, clamp_bp


TON_IOT_NETWORK_SHA256 = (
    "26ddc513552de36de6428b2e578efaed2b57504c716dfba847cc0109a64e1974"
)
TON_IOT_SOURCE_NAME = "ToN_IoT train_test_network.csv"
TON_IOT_ATTACK_TYPES = (
    "backdoor",
    "ddos",
    "dos",
    "injection",
    "mitm",
    "password",
    "ransomware",
    "scanning",
    "xss",
)

NUMERIC_COLUMNS = (
    "duration",
    "src_bytes",
    "dst_bytes",
    "src_pkts",
    "dst_pkts",
    "src_ip_bytes",
    "dst_ip_bytes",
)
MODEL_NUMERIC_COLUMNS = (*NUMERIC_COLUMNS, "src_port", "dst_port")
MODEL_CATEGORICAL_COLUMNS = ("proto", "service", "conn_state")
REQUIRED_COLUMNS = {
    *NUMERIC_COLUMNS,
    "src_ip",
    "dst_ip",
    "dst_port",
    "conn_state",
    "service",
    "label",
    "type",
}
FAILURE_STATES = {"REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH"}

DEFAULT_TRACE_WEIGHTS_BP: Dict[str, int] = {
    "vulnerability": 250,
    "firmware_gap": 250,
    "failure_rate": 2000,
    "request_frequency": 2000,
    "behavior_drift": 2500,
    "network_risk": 2500,
    "resource_sensitivity": 500,
}


@dataclass(frozen=True)
class TraceRiskWindow:
    """One logical monitoring window derived from real network-flow rows."""

    features: RiskFeatures
    phase: str
    attack_type: str
    ground_truth_attack: bool
    attack_fraction: float
    source_row_min: int
    source_row_max: int
    failure_rate_raw: float
    request_intensity_raw: float
    behavior_drift_raw: float
    categorical_surprise_raw: float
    destination_fanout_raw: float
    detector_probability_raw: float


def _stable_seed(*parts: object) -> int:
    digest = hashlib.sha256(
        "|".join(str(part) for part in parts).encode("utf-8")
    ).digest()
    return int.from_bytes(digest[:8], "big", signed=False)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class TonIoTTraceSource:
    """Load, calibrate and replay the ToN_IoT network-flow subset."""

    def __init__(
        self,
        path: str | Path,
        *,
        expected_sha256: str = TON_IOT_NETWORK_SHA256,
        window_rows: int = 32,
        calibration_rows: int = 6400,
        attack_mix_ratio: float = 0.5,
        detector_full_scale_probability: float = 0.5,
        attack_start_fraction: float = 0.25,
        attack_end_fraction: float = 0.60,
        training_fraction: float = 0.60,
        split_block_rows: int = 256,
        model_rows_per_type: int = 4000,
        model_estimators: int = 120,
        model_seed: int = 20260712,
        static_features_bp: Mapping[str, int] | None = None,
    ) -> None:
        self.path = Path(path).expanduser().resolve()
        if not self.path.is_file():
            raise FileNotFoundError(
                f"ToN_IoT CSV not found: {self.path}. "
                "See data/ton_iot/README.md for provenance and download options."
            )
        if window_rows < 4:
            raise ValueError("window_rows must be at least 4")
        if calibration_rows < window_rows * 4:
            raise ValueError("calibration_rows must cover at least four windows")
        if not 0.0 < attack_mix_ratio <= 1.0:
            raise ValueError("attack_mix_ratio must be in (0, 1]")
        if not 0.0 < detector_full_scale_probability <= 1.0:
            raise ValueError(
                "detector_full_scale_probability must be in (0, 1]"
            )
        if not 0.0 < attack_start_fraction < attack_end_fraction < 1.0:
            raise ValueError(
                "attack fractions must satisfy 0 < start < end < 1"
            )
        if not 0.5 <= training_fraction < 0.9:
            raise ValueError("training_fraction must be in [0.5, 0.9)")
        if model_rows_per_type < 100:
            raise ValueError("model_rows_per_type must be at least 100")
        if model_estimators < 10:
            raise ValueError("model_estimators must be at least 10")
        if split_block_rows < window_rows:
            raise ValueError("split_block_rows must be at least window_rows")

        self.sha256 = _file_sha256(self.path)
        if expected_sha256 and self.sha256.lower() != expected_sha256.lower():
            raise ValueError(
                "unexpected ToN_IoT file hash: "
                f"expected {expected_sha256}, got {self.sha256}"
            )

        self.window_rows = int(window_rows)
        self.calibration_rows = int(calibration_rows)
        self.attack_mix_ratio = float(attack_mix_ratio)
        self.detector_full_scale_probability = float(
            detector_full_scale_probability
        )
        self.attack_start_fraction = float(attack_start_fraction)
        self.attack_end_fraction = float(attack_end_fraction)
        self.training_fraction = float(training_fraction)
        self.split_block_rows = int(split_block_rows)
        self.model_rows_per_type = int(model_rows_per_type)
        self.model_estimators = int(model_estimators)
        self.model_seed = int(model_seed)
        static = dict(static_features_bp or {})
        self.static_features_bp = {
            "vulnerability": clamp_bp(static.get("vulnerability", 500)),
            "firmware_gap": clamp_bp(static.get("firmware_gap", 500)),
            "resource_sensitivity": clamp_bp(
                static.get("resource_sensitivity", 6000)
            ),
        }

        data = pd.read_csv(self.path, low_memory=False)
        missing = sorted(REQUIRED_COLUMNS - set(data.columns))
        if missing:
            raise ValueError(f"ToN_IoT CSV is missing columns: {missing}")
        data = data.copy()
        data["type"] = data["type"].astype(str).str.strip().str.lower()
        data["_source_row"] = data.index.astype(int) + 2
        self.data = data

        training_parts = []
        evaluation_pools = {}
        for name, group in data.groupby("type", sort=False):
            positions = np.arange(len(group), dtype=int)
            block_ids = positions // self.split_block_rows
            train_blocks = {
                int(block_id)
                for block_id in np.unique(block_ids)
                if (
                    _stable_seed(
                        self.model_seed,
                        name,
                        int(block_id),
                        "split",
                    )
                    % 1_000_000
                )
                < int(self.training_fraction * 1_000_000)
            }
            train_mask = np.array(
                [int(block_id) in train_blocks for block_id in block_ids],
                dtype=bool,
            )
            training_parts.append(group.iloc[train_mask].copy())
            evaluation_pools[str(name)] = group.iloc[~train_mask].copy()
        self._training_data = pd.concat(training_parts, ignore_index=False)

        normal_training = self._training_data[
            self._training_data["type"] == "normal"
        ]
        if len(normal_training) < calibration_rows:
            raise ValueError("not enough normal rows for calibration and replay")
        # Evenly sample the training-only normal portion. Labels never enter
        # feature computation, and every replay row comes from the disjoint
        # evaluation portion of its class.
        calibration_positions = np.linspace(
            0,
            len(normal_training) - 1,
            num=calibration_rows,
            dtype=int,
        )
        self._calibration = normal_training.iloc[
            calibration_positions
        ].copy()
        self._normal_pool = evaluation_pools["normal"]
        self._attack_pools = {
            name: evaluation_pools[name]
            for name in TON_IOT_ATTACK_TYPES
            if name in evaluation_pools
        }
        self._fit_detector()
        self._fit_normal_profile()

    @classmethod
    def from_config(cls, config: Mapping[str, object]) -> "TonIoTTraceSource":
        return cls(
            str(
                config.get(
                    "risk_dataset_path",
                    "data/ton_iot/train_test_network.csv",
                )
            ),
            expected_sha256=str(
                config.get("risk_dataset_sha256", TON_IOT_NETWORK_SHA256)
            ),
            window_rows=int(config.get("risk_dataset_window_rows", 32)),
            calibration_rows=int(
                config.get("risk_dataset_calibration_rows", 6400)
            ),
            attack_mix_ratio=float(
                config.get("risk_attack_mix_ratio", 0.5)
            ),
            detector_full_scale_probability=float(
                config.get("risk_detector_full_scale_probability", 0.5)
            ),
            attack_start_fraction=float(
                config.get("risk_attack_start_fraction", 0.25)
            ),
            attack_end_fraction=float(
                config.get("risk_attack_end_fraction", 0.60)
            ),
            training_fraction=float(
                config.get("risk_dataset_training_fraction", 0.60)
            ),
            split_block_rows=int(
                config.get("risk_dataset_split_block_rows", 256)
            ),
            model_rows_per_type=int(
                config.get("risk_detector_rows_per_type", 4000)
            ),
            model_estimators=int(
                config.get("risk_detector_estimators", 120)
            ),
            model_seed=int(config.get("seed", 20260712)),
            static_features_bp=config.get("risk_static_features_bp", {}),
        )

    @property
    def available_attack_types(self) -> tuple[str, ...]:
        return tuple(self._attack_pools)

    def _numeric_log_frame(self, frame: pd.DataFrame) -> pd.DataFrame:
        numeric = (
            frame[list(NUMERIC_COLUMNS)]
            .apply(pd.to_numeric, errors="coerce")
            .fillna(0.0)
            .clip(lower=0.0)
        )
        return np.log1p(numeric)

    def _model_matrix(self, frame: pd.DataFrame) -> np.ndarray:
        numeric = (
            frame[list(MODEL_NUMERIC_COLUMNS)]
            .apply(pd.to_numeric, errors="coerce")
            .fillna(0.0)
            .clip(lower=0.0)
        )
        numeric_matrix = np.log1p(numeric).to_numpy(dtype=float)
        categorical_columns = []
        for column in MODEL_CATEGORICAL_COLUMNS:
            mapping = self._category_maps[column]
            categorical_columns.append(
                frame[column]
                .astype(str)
                .map(mapping)
                .fillna(-1)
                .to_numpy(dtype=float)
            )
        return np.column_stack([numeric_matrix, *categorical_columns])

    def _fit_detector(self) -> None:
        self._category_maps = {}
        for column in MODEL_CATEGORICAL_COLUMNS:
            values = sorted(
                self._training_data[column].astype(str).unique().tolist()
            )
            self._category_maps[column] = {
                value: index for index, value in enumerate(values)
            }

        samples = []
        for name, group in self._training_data.groupby("type", sort=False):
            count = min(self.model_rows_per_type, len(group))
            samples.append(
                group.sample(
                    n=count,
                    replace=False,
                    random_state=_stable_seed(
                        self.model_seed,
                        name,
                        "detector_train",
                    )
                    % (2**32),
                )
            )
        training = pd.concat(samples, ignore_index=False)
        target = (training["type"] != "normal").astype(int).to_numpy()
        self._detector = RandomForestClassifier(
            n_estimators=self.model_estimators,
            max_depth=16,
            min_samples_leaf=3,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=self.model_seed,
        )
        self._detector.fit(self._model_matrix(training), target)

        evaluation_samples = []
        for name, group in {
            "normal": self._normal_pool,
            **self._attack_pools,
        }.items():
            count = min(1000, len(group))
            evaluation_samples.append(
                group.sample(
                    n=count,
                    replace=False,
                    random_state=_stable_seed(
                        self.model_seed,
                        name,
                        "detector_eval",
                    )
                    % (2**32),
                )
            )
        evaluation = pd.concat(evaluation_samples, ignore_index=False)
        truth = (evaluation["type"] != "normal").astype(int).to_numpy()
        probability = self._detector.predict_proba(
            self._model_matrix(evaluation)
        )[:, 1]
        predicted = probability >= 0.5
        tp = int(np.logical_and(predicted, truth == 1).sum())
        fp = int(np.logical_and(predicted, truth == 0).sum())
        fn = int(np.logical_and(~predicted, truth == 1).sum())
        tn = int(np.logical_and(~predicted, truth == 0).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        self.detector_metrics = {
            "evaluation_rows": int(len(evaluation)),
            "accuracy": (tp + tn) / max(1, len(evaluation)),
            "precision": precision,
            "recall": recall,
            "f1": (
                2.0 * precision * recall / (precision + recall)
                if precision + recall
                else 0.0
            ),
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        }

    def _detector_probability(self, frame: pd.DataFrame) -> float:
        return float(
            self._detector.predict_proba(self._model_matrix(frame))[:, 1].mean()
        )

    def _fit_normal_profile(self) -> None:
        normal_log = self._numeric_log_frame(self._calibration)
        self._normal_median = normal_log.median()
        mad = (normal_log - self._normal_median).abs().median()
        self._normal_mad = mad.mask(mad <= 1e-9, 0.1)
        self._conn_probability = self._calibration[
            "conn_state"
        ].value_counts(normalize=True)
        self._service_probability = self._calibration[
            "service"
        ].value_counts(normalize=True)

        calibration_metrics = []
        usable = len(self._calibration) - (
            len(self._calibration) % self.window_rows
        )
        for start in range(0, usable, self.window_rows):
            calibration_metrics.append(
                self._window_metrics(
                    self._calibration.iloc[start : start + self.window_rows]
                )
            )
        metric_frame = pd.DataFrame(calibration_metrics)
        self._normal_bounds = {}
        for name in metric_frame.columns:
            low = float(metric_frame[name].quantile(0.50))
            high = float(metric_frame[name].quantile(0.99))
            if not math.isfinite(low) or not math.isfinite(high):
                raise ValueError(f"invalid normal calibration for {name}")
            if high <= low:
                high = low + max(abs(low) * 0.05, 1e-3)
            self._normal_bounds[name] = (low, high)

    def _window_metrics(self, frame: pd.DataFrame) -> Dict[str, float]:
        values = self._numeric_log_frame(frame)
        failure_rate = frame["conn_state"].isin(FAILURE_STATES).mean()
        packets = (
            pd.to_numeric(frame["src_pkts"], errors="coerce").fillna(0.0)
            + pd.to_numeric(frame["dst_pkts"], errors="coerce").fillna(0.0)
        )
        duration = (
            pd.to_numeric(frame["duration"], errors="coerce")
            .fillna(0.0)
            .clip(lower=0.001)
        )
        request_intensity = float(np.log1p(packets / duration).mean())
        behavior_drift = float(
            (
                (values - self._normal_median).abs()
                / self._normal_mad
            )
            .clip(lower=0.0, upper=10.0)
            .mean(axis=1)
            .mean()
        )
        conn_probability = frame["conn_state"].map(
            self._conn_probability
        ).fillna(1e-6)
        service_probability = frame["service"].map(
            self._service_probability
        ).fillna(1e-6)
        categorical_surprise = float(
            (
                -np.log(conn_probability + 1e-6)
                - np.log(service_probability + 1e-6)
            ).mean()
            / 2.0
        )
        destination_fanout = float(
            frame[["dst_ip", "dst_port"]]
            .astype(str)
            .drop_duplicates()
            .shape[0]
            / max(1, len(frame))
        )
        detector_probability = self._detector_probability(frame)
        return {
            "failure_rate": float(failure_rate),
            "request_intensity": request_intensity,
            "behavior_drift": behavior_drift,
            "categorical_surprise": categorical_surprise,
            "destination_fanout": destination_fanout,
            "detector_probability": detector_probability,
        }

    def _normalize(self, name: str, value: float) -> int:
        low, high = self._normal_bounds[name]
        ratio = (float(value) - low) / (high - low)
        return clamp_bp(max(0.0, min(1.0, ratio)) * 10000.0)

    def _features_from_metrics(
        self,
        metrics: Mapping[str, float],
    ) -> RiskFeatures:
        categorical = self._normalize(
            "categorical_surprise",
            metrics["categorical_surprise"],
        )
        fanout = self._normalize(
            "destination_fanout",
            metrics["destination_fanout"],
        )
        heuristic_network_risk = clamp_bp(
            0.65 * categorical + 0.35 * fanout
        )
        # The detector produces one probability per flow and the window metric
        # is their mean. A 50/50 normal/attack injection therefore averages
        # near 0.5 even when individual predictions are confident. Rescale the
        # configured operating point to full window-level network severity.
        detector_risk = clamp_bp(
            float(metrics["detector_probability"])
            / self.detector_full_scale_probability
            * 10000.0
        )
        # Ordered flow subsets exhibit legitimate distribution shifts. Use the
        # held-out detector confidence as a gate on rule-based deviations so a
        # single unusual but classifier-benign window does not trigger a RAC
        # restriction. At 50% attack injection the gate reaches 1.0.
        detector_gate = 0.20 + 0.80 * min(
            1.0,
            float(metrics["detector_probability"])
            / self.detector_full_scale_probability,
        )
        network_risk = clamp_bp(
            0.75 * detector_risk
            + 0.25 * heuristic_network_risk * detector_gate
        )
        return RiskFeatures(
            vulnerability=self.static_features_bp["vulnerability"],
            firmware_gap=self.static_features_bp["firmware_gap"],
            failure_rate=clamp_bp(
                self._normalize("failure_rate", metrics["failure_rate"])
                * detector_gate
            ),
            request_frequency=clamp_bp(
                self._normalize(
                    "request_intensity",
                    metrics["request_intensity"],
                )
                * detector_gate
            ),
            behavior_drift=clamp_bp(
                self._normalize(
                    "behavior_drift",
                    metrics["behavior_drift"],
                )
                * detector_gate
            ),
            network_risk=network_risk,
            resource_sensitivity=self.static_features_bp[
                "resource_sensitivity"
            ],
        )

    def _take_block(
        self,
        pool: pd.DataFrame,
        count: int,
        *seed_parts: object,
    ) -> pd.DataFrame:
        if count == 0:
            return pool.iloc[:0].copy()
        if pool.empty:
            raise ValueError("cannot draw rows from an empty trace pool")
        if count > len(pool):
            # MITM has only 1,043 rows in the public train/test subset. Keep
            # every logical window free of duplicate rows, but permit a
            # deterministic circular replay across the whole scenario.
            start = _stable_seed(*seed_parts) % len(pool)
            positions = (start + np.arange(count, dtype=int)) % len(pool)
            return pool.iloc[positions].copy()
        maximum_start = len(pool) - count
        start = (
            _stable_seed(*seed_parts) % (maximum_start + 1)
            if maximum_start
            else 0
        )
        return pool.iloc[start : start + count].copy()

    def scenario_frames(
        self,
        attack_type: str,
        *,
        windows: int,
        seed: int,
    ) -> list[TraceRiskWindow]:
        """Build normal-attack-recovery windows from real flow records."""

        attack_type = str(attack_type).strip().lower()
        if windows < 3:
            raise ValueError("windows must be at least 3")
        if attack_type != "normal" and attack_type not in self._attack_pools:
            raise ValueError(
                f"unknown ToN_IoT attack type {attack_type!r}; "
                f"available={self.available_attack_types}"
            )

        if attack_type == "normal":
            attack_start = windows
            attack_end = windows
            attack_rows_per_window = 0
        else:
            attack_start = max(1, int(round(windows * self.attack_start_fraction)))
            attack_end = min(
                windows - 1,
                max(attack_start + 1, int(round(windows * self.attack_end_fraction))),
            )
            attack_rows_per_window = max(
                1,
                int(round(self.window_rows * self.attack_mix_ratio)),
            )

        attack_windows = max(0, attack_end - attack_start)
        normal_rows_needed = (
            (windows - attack_windows) * self.window_rows
            + attack_windows * (self.window_rows - attack_rows_per_window)
        )
        attack_rows_needed = attack_windows * attack_rows_per_window
        normal_rows = self._take_block(
            self._normal_pool,
            normal_rows_needed,
            self.sha256,
            seed,
            attack_type,
            "normal",
        )
        attack_rows = (
            self._take_block(
                self._attack_pools[attack_type],
                attack_rows_needed,
                self.sha256,
                seed,
                attack_type,
                "attack",
            )
            if attack_rows_needed
            else self._normal_pool.iloc[:0].copy()
        )

        normal_cursor = 0
        attack_cursor = 0
        result: list[TraceRiskWindow] = []
        for window in range(windows):
            inside = attack_start <= window < attack_end
            current_attack_count = attack_rows_per_window if inside else 0
            current_normal_count = self.window_rows - current_attack_count
            normal_part = normal_rows.iloc[
                normal_cursor : normal_cursor + current_normal_count
            ]
            normal_cursor += current_normal_count
            attack_part = attack_rows.iloc[
                attack_cursor : attack_cursor + current_attack_count
            ]
            attack_cursor += current_attack_count
            frame = pd.concat([normal_part, attack_part], ignore_index=False)
            if inside:
                frame = frame.sample(
                    frac=1.0,
                    random_state=_stable_seed(seed, attack_type, window) % (2**32),
                )
            metrics = self._window_metrics(frame)
            source_rows = frame["_source_row"].astype(int)
            phase = (
                "attack"
                if inside
                else "pre_attack"
                if window < attack_start
                else "recovery"
                if attack_type != "normal"
                else "normal"
            )
            result.append(
                TraceRiskWindow(
                    features=self._features_from_metrics(metrics),
                    phase=phase,
                    attack_type=attack_type,
                    ground_truth_attack=inside,
                    attack_fraction=current_attack_count / self.window_rows,
                    source_row_min=int(source_rows.min()),
                    source_row_max=int(source_rows.max()),
                    failure_rate_raw=metrics["failure_rate"],
                    request_intensity_raw=metrics["request_intensity"],
                    behavior_drift_raw=metrics["behavior_drift"],
                    categorical_surprise_raw=metrics[
                        "categorical_surprise"
                    ],
                    destination_fanout_raw=metrics[
                        "destination_fanout"
                    ],
                    detector_probability_raw=metrics[
                        "detector_probability"
                    ],
                )
            )
        return result


def trace_weights_from_config(
    config: Mapping[str, object],
) -> Dict[str, int]:
    values = config.get("risk_trace_weights_bp", DEFAULT_TRACE_WEIGHTS_BP)
    weights = {str(key): int(value) for key, value in dict(values).items()}
    if sum(weights.values()) != 10000:
        raise ValueError("risk_trace_weights_bp must sum to 10000")
    return weights
