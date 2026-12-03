"""参数化网络与暴露窗口仿真。

密码运算时延由真实库实际测量；本文件只计算网络和控制路径的合成
时延，不调用 sleep，也不把结果冒充为真实工业链路测量。
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class NetworkProfile:
    name: str
    rtt_ms: float
    bandwidth_mbps: float
    loss_rate: float

    def __post_init__(self) -> None:
        if self.rtt_ms < 0 or self.bandwidth_mbps <= 0:
            raise ValueError("invalid network latency or bandwidth")
        if not 0 <= self.loss_rate < 1:
            raise ValueError("loss_rate must be in [0, 1)")


NETWORK_PROFILES: Dict[str, NetworkProfile] = {
    "N0_local": NetworkProfile("N0_local", 0.0, 10000.0, 0.0),
    "N1_lan": NetworkProfile("N1_lan", 20.0, 100.0, 0.0),
    "N2_edge": NetworkProfile("N2_edge", 50.0, 10.0, 0.01),
    "N3_degraded": NetworkProfile("N3_degraded", 100.0, 5.0, 0.01),
    "N4_constrained": NetworkProfile(
        "N4_constrained",
        200.0,
        1.0,
        0.03,
    ),
}


@dataclass(frozen=True)
class NetworkEstimate:
    delay_ms: float
    retransmissions: int
    attempts: int


def estimate_network_delay(
    total_bytes: int,
    round_trips: int,
    profile: NetworkProfile,
    seed: int,
    max_attempts_per_round: int = 8,
) -> NetworkEstimate:
    """计算参数化链路时延。

    每个逻辑往返在丢包时重试；字节序列化时延按总负载和带宽计算。
    这是确定种子的 Monte Carlo 模型，不是 netem 实测。
    """

    rng = random.Random(seed)
    attempts = 0
    retransmissions = 0
    for _ in range(max(0, round_trips)):
        local_attempts = 1
        while (
            local_attempts < max_attempts_per_round
            and rng.random() < profile.loss_rate
        ):
            local_attempts += 1
            retransmissions += 1
        attempts += local_attempts

    serialization_ms = (
        max(0, int(total_bytes))
        * 8.0
        / (profile.bandwidth_mbps * 1_000_000.0)
        * 1000.0
    )
    # 重传会再次发送近似相同的平均负载。
    if round_trips > 0 and retransmissions:
        serialization_ms *= attempts / round_trips
    return NetworkEstimate(
        delay_ms=attempts * profile.rtt_ms + serialization_ms,
        retransmissions=retransmissions,
        attempts=attempts,
    )


@dataclass(frozen=True)
class ExposureParameters:
    remaining_ttl_ms: float
    monitor_interval_ms: float
    score_ms: float
    decision_ms: float
    delivery_ms: float
    apply_ms: float
    gate_ms: float
    request_interval_ms: float
    request_phase_ms: float = 0.0
    clock_skew_ms: float = 0.0
    notice_delivered: bool = True


@dataclass(frozen=True)
class ExposureResult:
    control_path_ms: float
    natural_expiry_ms: float
    theoretical_bound_ms: float
    observed_last_accepted_ms: float
    observation_error_ms: float
    accepted_after_event: int


def simulate_exposure(params: ExposureParameters) -> ExposureResult:
    """用虚拟时钟计算异常后的最大访问暴露时间。

    最坏情况下异常刚好发生在一次监测之后，因此控制路径包含完整监测
    窗口。若通知丢失，只有剩余 TTL（加时钟偏差）提供上界。
    """

    values = [
        params.remaining_ttl_ms,
        params.monitor_interval_ms,
        params.score_ms,
        params.decision_ms,
        params.delivery_ms,
        params.apply_ms,
        params.gate_ms,
        params.request_interval_ms,
        params.request_phase_ms,
        params.clock_skew_ms,
    ]
    if any(value < 0 for value in values):
        raise ValueError("exposure timing parameters cannot be negative")
    if params.request_interval_ms <= 0:
        raise ValueError("request_interval_ms must be positive")
    if params.request_phase_ms >= params.request_interval_ms:
        raise ValueError("request_phase_ms must be smaller than interval")

    control_path = (
        params.monitor_interval_ms
        + params.score_ms
        + params.decision_ms
        + params.delivery_ms
        + params.apply_ms
        + params.gate_ms
    )
    natural_expiry = (
        params.remaining_ttl_ms + params.clock_skew_ms
    )
    bound = (
        min(natural_expiry, control_path)
        if params.notice_delivered
        else natural_expiry
    )

    # 独立离散事件采样：异常后的首个请求相位可随机落在一个请求周期内。
    # 只有严格早于控制生效/自然过期边界的请求会被接受。
    request_times = []
    current = params.request_phase_ms
    while current < bound:
        request_times.append(current)
        current += params.request_interval_ms
    accepted = len(request_times)
    last_accepted = request_times[-1] if request_times else 0.0
    return ExposureResult(
        control_path_ms=control_path,
        natural_expiry_ms=natural_expiry,
        theoretical_bound_ms=bound,
        observed_last_accepted_ms=last_accepted,
        observation_error_ms=max(0.0, bound - last_accepted),
        accepted_after_event=accepted,
    )
