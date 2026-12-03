"""风险公式、滞回状态机、网络模型和暴露窗口测试。"""

from ssi_rac.risk import (
    RiskFeatures,
    RiskPolicy,
    RiskStateMachine,
    ttl_is_monotonic,
)
from ssi_rac.simulation import (
    ExposureParameters,
    NETWORK_PROFILES,
    estimate_network_delay,
    simulate_exposure,
)


def test_adaptive_ttl_is_monotonic() -> None:
    policy = RiskPolicy()
    assert ttl_is_monotonic(policy, range(0, 10001, 250))
    assert policy.adaptive_ttl_s(0) == policy.ttl_max_s
    assert policy.adaptive_ttl_s(10000) == policy.ttl_min_s


def test_medium_hysteresis_and_high_immediate_suspend() -> None:
    policy = RiskPolicy()
    machine = RiskStateMachine(policy)
    medium = RiskFeatures(
        vulnerability=4000,
        firmware_gap=4000,
        failure_rate=4000,
        request_frequency=4000,
        behavior_drift=4000,
        network_risk=4000,
        resource_sensitivity=4000,
    )
    first = machine.update(medium)
    second = machine.update(medium)
    third = machine.update(medium)
    assert first.state == "active"
    # 第一个窗口的平滑值仍低于 medium；之后还需连续两个 medium 窗口。
    assert second.state == "active"
    assert third.state == "restricted"

    high = RiskFeatures(
        vulnerability=9000,
        firmware_gap=9000,
        failure_rate=9000,
        request_frequency=9000,
        behavior_drift=9000,
        network_risk=9000,
        resource_sensitivity=9000,
    )
    assert machine.update(high).state in {"suspended", "denied"}


def test_critical_override_bypasses_smoothing() -> None:
    machine = RiskStateMachine()
    low = RiskFeatures()
    observation = machine.update(low, critical_override=True)
    assert observation.smoothed_score_bp == 10000
    assert observation.state == "denied"


def test_exposure_is_bounded_and_partition_falls_back_to_ttl() -> None:
    delivered = simulate_exposure(
        ExposureParameters(
            remaining_ttl_ms=10000,
            monitor_interval_ms=1000,
            score_ms=1,
            decision_ms=1,
            delivery_ms=50,
            apply_ms=1,
            gate_ms=1,
            request_interval_ms=100,
            notice_delivered=True,
        )
    )
    partition = simulate_exposure(
        ExposureParameters(
            remaining_ttl_ms=10000,
            monitor_interval_ms=1000,
            score_ms=1,
            decision_ms=1,
            delivery_ms=50,
            apply_ms=1,
            gate_ms=1,
            request_interval_ms=100,
            notice_delivered=False,
        )
    )
    assert delivered.observed_last_accepted_ms <= delivered.theoretical_bound_ms
    assert delivered.observation_error_ms <= 100
    assert partition.theoretical_bound_ms == 10000
    assert delivered.theoretical_bound_ms < partition.theoretical_bound_ms


def test_network_model_is_deterministic_and_constrained_is_slower() -> None:
    local = estimate_network_delay(
        50000,
        10,
        NETWORK_PROFILES["N0_local"],
        seed=7,
    )
    constrained_a = estimate_network_delay(
        50000,
        10,
        NETWORK_PROFILES["N4_constrained"],
        seed=7,
    )
    constrained_b = estimate_network_delay(
        50000,
        10,
        NETWORK_PROFILES["N4_constrained"],
        seed=7,
    )
    assert constrained_a == constrained_b
    assert constrained_a.delay_ms > local.delay_ms
