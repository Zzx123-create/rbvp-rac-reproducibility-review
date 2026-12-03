"""ToN_IoT provenance, split and trace-driven risk regression tests."""

from pathlib import Path

import pytest

from ssi_rac.risk import RiskPolicy, RiskStateMachine
from ssi_rac.trace_risk import (
    TON_IOT_NETWORK_SHA256,
    TonIoTTraceSource,
    trace_weights_from_config,
)


ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "ton_iot" / "train_test_network.csv"


@pytest.fixture(scope="module")
def source() -> TonIoTTraceSource:
    return TonIoTTraceSource(
        DATASET,
        expected_sha256=TON_IOT_NETWORK_SHA256,
        model_rows_per_type=500,
        model_estimators=20,
        model_seed=17,
    )


def test_trace_split_hash_and_detector_validation(
    source: TonIoTTraceSource,
) -> None:
    assert source.sha256 == TON_IOT_NETWORK_SHA256
    assert set(source._training_data.index).isdisjoint(
        set(source._normal_pool.index)
    )
    for pool in source._attack_pools.values():
        assert set(source._training_data.index).isdisjoint(set(pool.index))
    assert source.detector_metrics["f1"] > 0.90
    assert source.detector_metrics["false_positive_rate"] < 0.10


def test_labels_do_not_enter_window_risk_features(
    source: TonIoTTraceSource,
) -> None:
    frame = source._normal_pool.iloc[: source.window_rows].copy()
    original = source._features_from_metrics(source._window_metrics(frame))
    frame["label"] = 1
    frame["type"] = "ddos"
    changed_labels = source._features_from_metrics(source._window_metrics(frame))
    assert original == changed_labels


def test_trace_injection_raises_risk_after_normal_warmup(
    source: TonIoTTraceSource,
) -> None:
    frames = source.scenario_frames("ddos", windows=20, seed=23)
    machine = RiskStateMachine(
        RiskPolicy(),
        trace_weights_from_config({}),
    )
    observations = [machine.update(frame.features) for frame in frames]
    pre_scores = [
        observation.smoothed_score_bp
        for observation, frame in zip(observations, frames)
        if frame.phase == "pre_attack"
    ]
    attack_scores = [
        observation.smoothed_score_bp
        for observation, frame in zip(observations, frames)
        if frame.phase == "attack"
    ]
    assert all(not frame.ground_truth_attack for frame in frames[:5])
    assert max(pre_scores) < RiskPolicy().low_threshold_bp
    assert max(attack_scores) >= RiskPolicy().low_threshold_bp
