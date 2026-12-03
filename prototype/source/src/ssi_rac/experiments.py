"""完整实验入口：真实密码运算、基线、消融和受控仿真。

实验性质分为两类：

1. 真实测量：AnonCreds/CL、CL_ACCUM、Ed25519、PDP/PEP 本地处理；
2. 轨迹驱动实验：ToN_IoT 实验室流量特征与受控攻击注入；
3. 参数化仿真：网络 RTT/带宽/丢包与暴露窗口。

两类数据在 suite 和 metric 字段中明确区分，不能把仿真结果写成真实
工业设备或真实链路实测。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import csv
import importlib.metadata
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import time
import threading
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import psutil
from anoncreds import Presentation
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from .access_control import (
    DeviceSession,
    PDP,
    PEP,
    tamper_rac,
)
from .anoncreds_system import (
    ANONCREDS_MAX_SCHEMA_ATTRIBUTES,
    AnonCredsSSIEnvironment,
    RBVPSession,
    RevocationStateReceiver,
    SignedRevocationState,
    VC_TYPES,
)
from .core import (
    AccessContext,
    AuthResult,
    RBVP,
    RAC,
    SoftRevocationNotice,
    canonical_json,
    now_s,
    public_key_b64,
    random_nonce_hex,
    sign_b64,
)
from .risk import (
    RiskPolicy,
    RiskStateMachine,
    run_scenario,
)
from .trace_risk import (
    TON_IOT_SOURCE_NAME,
    TonIoTTraceSource,
    TraceRiskWindow,
    trace_weights_from_config,
)
from .simulation import (
    ExposureParameters,
    NETWORK_PROFILES,
    estimate_network_delay,
    simulate_exposure,
)
from .variants import (
    ABLATION_SCHEMES,
    BASELINE_SCHEMES,
    SchemeConfig,
    get_scheme,
)
from .extended_experiments import (
    PeakRSSMonitor,
    full_auth_concurrency_benchmark,
    lifecycle_benchmark,
    risk_control_loop_benchmark,
)
from . import __version__ as source_version


RAW_FIELDS = [
    "run_id",
    "seed",
    "suite",
    "scheme",
    "scenario",
    "attrs_per_vc",
    "disclosed_attrs",
    "access_count",
    "concurrency",
    "revocation_capacity",
    "active_racs",
    "holder_count",
    "dependency_target_fraction",
    "network_profile",
    "cpu_limit",
    "memory_limit",
    "repetition",
    "metric",
    "value",
    "unit",
    "success",
    "reason",
]

ATTACK_FIELDS = [
    "run_id",
    "seed",
    "scheme",
    "attack",
    "repetition",
    "accepted",
    "expected_accepted",
    "pass",
    "reason",
]

RISK_FIELDS = [
    "run_id",
    "seed",
    "scheme",
    "scenario",
    "window",
    "raw_score_bp",
    "smoothed_score_bp",
    "risk_level",
    "effective_score_bp",
    "effective_risk_level",
    "state",
    "transition",
    "ttl_s",
    "critical_override",
    "data_source",
    "dataset_sha256",
    "phase",
    "ground_truth_attack",
    "attack_fraction",
    "source_row_min",
    "source_row_max",
    "failure_rate_raw",
    "request_intensity_raw",
    "behavior_drift_raw",
    "categorical_surprise_raw",
    "destination_fanout_raw",
    "detector_probability_raw",
]


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        config = json.load(handle)
    validate_config(config)
    return config


def validate_config(config: Dict[str, Any]) -> None:
    """尽早拒绝容易导致无效论文结果的配置。"""

    required = {
        "seed",
        "attributes_per_vc",
        "access_counts",
        "warmup",
        "repetitions",
        "baseline_schemes",
        "ablation_schemes",
        "revocation_capacity",
    }
    missing = sorted(required - set(config))
    if missing:
        raise ValueError(f"missing config keys: {missing}")
    if any(int(value) < 4 for value in config["attributes_per_vc"]):
        raise ValueError("attributes_per_vc values must be at least 4")
    if any(
        int(value) > ANONCREDS_MAX_SCHEMA_ATTRIBUTES
        for value in config["attributes_per_vc"]
    ):
        raise ValueError(
            "attributes_per_vc values cannot exceed "
            f"{ANONCREDS_MAX_SCHEMA_ATTRIBUTES}, the AnonCreds schema limit"
        )
    if any(int(value) < 1 for value in config["access_counts"]):
        raise ValueError("access counts must be at least 1")
    for name in (
        list(config["baseline_schemes"])
        + list(config["ablation_schemes"])
    ):
        get_scheme(name)
    for name in config.get("network_profiles", []):
        if name not in NETWORK_PROFILES:
            raise ValueError(f"unknown network profile: {name}")

    capacity = int(config["revocation_capacity"])
    holder_counts = [
        int(value)
        for value in config.get("lifecycle_holder_counts", [1])
    ]
    if any(value < 1 for value in holder_counts):
        raise ValueError("lifecycle holder counts must be at least 1")
    if holder_counts and max(holder_counts) >= capacity:
        raise ValueError(
            "lifecycle holder count must be smaller than "
            "revocation_capacity because AnonCreds reserves index 0"
        )

    fractions = [
        float(value)
        for value in config.get(
            "dependency_target_fractions",
            [0.5],
        )
    ]
    if any(value <= 0.0 or value > 1.0 for value in fractions):
        raise ValueError(
            "dependency_target_fractions values must be in (0, 1]"
        )


class MetricRecorder:
    """统一生成长表格式 raw_metrics.csv。"""

    def __init__(
        self,
        run_id: str,
        seed: int,
        config: Dict[str, Any],
    ) -> None:
        self.run_id = run_id
        self.seed = seed
        self.config = config
        self.rows: List[Dict[str, Any]] = []
        self.cpu_limit = os.getenv("CPU_LIMIT", "host")
        self.memory_limit = os.getenv("MEMORY_LIMIT", "host")

    def add(
        self,
        suite: str,
        scheme: str,
        metric: str,
        value: float,
        unit: str,
        repetition: int,
        *,
        scenario: str = "",
        attrs_per_vc: int = 0,
        disclosed_attrs: int = 0,
        access_count: int = 0,
        concurrency: int = 0,
        revocation_capacity: int = 0,
        active_racs: int = 0,
        holder_count: int = 0,
        dependency_target_fraction: float = 0.0,
        network_profile: str = "",
        success: bool = True,
        reason: str = "",
        seed: Optional[int] = None,
    ) -> None:
        self.rows.append(
            {
                "run_id": self.run_id,
                "seed": self.seed if seed is None else seed,
                "suite": suite,
                "scheme": scheme,
                "scenario": scenario,
                "attrs_per_vc": attrs_per_vc,
                "disclosed_attrs": disclosed_attrs,
                "access_count": access_count,
                "concurrency": concurrency,
                "revocation_capacity": revocation_capacity,
                "active_racs": active_racs,
                "holder_count": holder_count,
                "dependency_target_fraction": dependency_target_fraction,
                "network_profile": network_profile,
                "cpu_limit": self.cpu_limit,
                "memory_limit": self.memory_limit,
                "repetition": repetition,
                "metric": metric,
                "value": float(value),
                "unit": unit,
                "success": bool(success),
                "reason": reason,
            }
        )


def _ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _nearest_rank(values: List[float], percentile: float) -> float:
    """小样本也不会外推的 nearest-rank 百分位数。"""

    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile / 100.0 * len(ordered)))
    return ordered[min(len(ordered), rank) - 1]


def _challenge_bytes(
    context: AccessContext,
    registry_versions: Dict[str, int],
) -> int:
    return len(
        canonical_json(
            {
                "context": context.to_dict(),
                "registry_versions": registry_versions,
                "proof_policy": "three-vc-minimal-disclosure",
            }
        )
    )


def _auth_internal_bytes(auth: AuthResult) -> int:
    return len(
        canonical_json(
            {
                "pid": auth.pid,
                "ephemeral_public_key": auth.ephemeral_public_key,
                "disclosed": auth.disclosed,
                "context": auth.context.to_dict(),
                "rbvp_digest": auth.rbvp_digest,
                "registry_dependencies": auth.registry_dependencies,
            }
        )
    )


def _create_verified_rbvp(
    env: AnonCredsSSIEnvironment,
    scheme: SchemeConfig,
    risk_score_bp: int = 1000,
) -> tuple[AccessContext, RBVPSession, AuthResult]:
    policy = RiskPolicy()
    context = env.new_context(
        risk_score_bp=risk_score_bp,
        risk_level=policy.level(risk_score_bp),
    )
    session = env.generate_rbvp(
        context,
        bind_proof_context=scheme.bind_proof_context,
    )
    ok, auth, reason = env.verify_rbvp(
        session.rbvp,
        context,
        bind_proof_context=scheme.bind_proof_context,
    )
    if not ok or auth is None:
        env.release_rbvp(session.rbvp)
        raise RuntimeError(f"RBVP verification failed: {reason}")
    return context, session, auth


def component_benchmark(
    env: AnonCredsSSIEnvironment,
    recorder: MetricRecorder,
    warmup: int,
    repetitions: int,
) -> None:
    """测量在线协议组件，不把离线初始化混入结果。"""

    scheme = get_scheme("adaptive_pop_dual")
    disclosed_count = sum(
        (2, 4, 3)
    )
    total = warmup + repetitions

    for index in range(total):
        record = index >= warmup
        repetition = index - warmup
        context = env.new_context()

        start = time.perf_counter_ns()
        session = env.generate_rbvp(
            context,
            bind_proof_context=True,
        )
        generation_ms = _ms(start)

        start = time.perf_counter_ns()
        ok, auth, reason = env.verify_rbvp(
            session.rbvp,
            context,
            bind_proof_context=True,
        )
        verification_ms = _ms(start)
        if not ok or auth is None:
            env.release_rbvp(session.rbvp)
            raise RuntimeError(f"component RBVP failed: {reason}")

        pdp = PDP(scheme)
        start = time.perf_counter_ns()
        _, rac = pdp.issue_rac(auth)
        rac_issue_ms = _ms(start)
        if rac is None:
            env.release_rbvp(session.rbvp)
            raise RuntimeError("component RAC issue failed")

        device = DeviceSession(
            session.ephemeral_private_key,
            rac,
            scheme,
        )
        start = time.perf_counter_ns()
        request = device.make_request(
            context.resource_id,
            context.action,
        )
        request_generation_ms = _ms(start)

        pep = PEP(pdp.public_key, scheme)
        start = time.perf_counter_ns()
        effect, access_reason = pep.verify_and_enforce(
            request,
            env.registry_versions,
        )
        rac_verify_ms = _ms(start)
        if effect not in {"permit", "limited_permit"}:
            env.release_rbvp(session.rbvp)
            raise RuntimeError(f"component RAC failed: {access_reason}")

        if record:
            common = {
                "suite": "components",
                "scheme": scheme.name,
                "repetition": repetition,
                "attrs_per_vc": env.attributes_per_vc,
                "disclosed_attrs": disclosed_count,
            }
            for metric, value, unit in (
                ("rbvp_generation_ms", generation_ms, "ms"),
                ("rbvp_verification_ms", verification_ms, "ms"),
                ("rac_issue_ms", rac_issue_ms, "ms"),
                (
                    "rac_request_generation_ms",
                    request_generation_ms,
                    "ms",
                ),
                ("rac_verification_ms", rac_verify_ms, "ms"),
                (
                    "rbvp_size_bytes",
                    len(session.rbvp.wire_bytes()),
                    "bytes",
                ),
                ("rac_size_bytes", len(rac.wire_bytes()), "bytes"),
                (
                    "rac_request_size_bytes",
                    len(request.wire_bytes()),
                    "bytes",
                ),
            ):
                recorder.add(
                    metric=metric,
                    value=value,
                    unit=unit,
                    **common,
                )
        env.release_rbvp(session.rbvp)


def session_once(
    env: AnonCredsSSIEnvironment,
    scheme: SchemeConfig,
    access_count: int,
) -> Dict[str, float]:
    """公平执行 N 次总访问。

    B1 为 N 次完整 RBVP；其余方案为 1 次 RBVP 加 N-1 次令牌访问。
    N=1 时仍计入令牌签发和返回开销。
    """

    if access_count < 1:
        raise ValueError("access_count must be at least 1")

    process = psutil.Process()
    rss_before = process.memory_info().rss
    cpu_start = time.process_time_ns()
    wall_start = time.perf_counter_ns()
    endpoint_bytes = 0
    system_bytes = 0
    round_trips = 0

    if scheme.full_rbvp_each_access:
        pdp = PDP(scheme)
        for _ in range(access_count):
            context = env.new_context()
            endpoint_bytes += _challenge_bytes(
                context,
                env.registry_versions,
            )
            session = env.generate_rbvp(
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            endpoint_bytes += len(session.rbvp.wire_bytes()) + 32
            ok, auth, reason = env.verify_rbvp(
                session.rbvp,
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            if not ok or auth is None:
                env.release_rbvp(session.rbvp)
                raise RuntimeError(f"B1 RBVP failed: {reason}")
            decision = pdp.decide(auth)
            if decision.effect not in {"allow", "shrink"}:
                env.release_rbvp(session.rbvp)
                raise RuntimeError("B1 authorization failed")
            system_bytes += (
                _challenge_bytes(context, env.registry_versions)
                + len(session.rbvp.wire_bytes())
                + _auth_internal_bytes(auth)
                + 32
            )
            round_trips += 2
            env.release_rbvp(session.rbvp)
    else:
        context, session, auth = _create_verified_rbvp(
            env,
            scheme,
        )
        endpoint_bytes += (
            _challenge_bytes(context, env.registry_versions)
            + len(session.rbvp.wire_bytes())
        )
        system_bytes += (
            endpoint_bytes + _auth_internal_bytes(auth)
        )
        round_trips += 2

        pdp = PDP(scheme)
        _, rac = pdp.issue_rac(auth)
        if rac is None:
            env.release_rbvp(session.rbvp)
            raise RuntimeError("token issue failed")
        endpoint_bytes += len(rac.wire_bytes()) + 32
        system_bytes += len(rac.wire_bytes()) + 32

        pep = PEP(pdp.public_key, scheme)
        device = DeviceSession(
            session.ephemeral_private_key,
            rac,
            scheme,
        )
        for _ in range(access_count - 1):
            request = device.make_request(
                context.resource_id,
                context.action,
            )
            endpoint_bytes += len(request.wire_bytes()) + 32
            system_bytes += len(request.wire_bytes()) + 32
            round_trips += 1
            effect, reason = pep.verify_and_enforce(
                request,
                env.registry_versions,
            )
            if effect not in {"permit", "limited_permit"}:
                env.release_rbvp(session.rbvp)
                raise RuntimeError(
                    f"token access failed: {effect}/{reason}"
                )
        env.release_rbvp(session.rbvp)

    wall_ms = _ms(wall_start)
    cpu_ms = (time.process_time_ns() - cpu_start) / 1_000_000.0
    rss_after = process.memory_info().rss
    return {
        "session_total_ms": wall_ms,
        "mean_cost_per_access_ms": wall_ms / access_count,
        "endpoint_communication_bytes": float(endpoint_bytes),
        "system_communication_bytes": float(system_bytes),
        "cpu_time_ms": cpu_ms,
        "rss_delta_bytes": float(max(0, rss_after - rss_before)),
        "round_trips": float(round_trips),
    }


def session_benchmark(
    env: AnonCredsSSIEnvironment,
    recorder: MetricRecorder,
    scheme_names: Iterable[str],
    access_counts: Iterable[int],
    warmup: int,
    repetitions: int,
    suite: str,
    seed: int,
) -> None:
    """随机打乱方案顺序，降低运行顺序造成的系统偏差。"""

    rng = random.Random(seed)
    schemes = [get_scheme(name) for name in scheme_names]
    for access_count in access_counts:
        for index in range(warmup + repetitions):
            order = list(schemes)
            rng.shuffle(order)
            for scheme in order:
                values = session_once(env, scheme, access_count)
                if index < warmup:
                    continue
                for metric, value in values.items():
                    unit = (
                        "bytes"
                        if metric.endswith("_bytes")
                        else "count"
                        if metric == "round_trips"
                        else "ms"
                    )
                    recorder.add(
                        suite=suite,
                        scheme=scheme.name,
                        metric=metric,
                        value=value,
                        unit=unit,
                        repetition=index - warmup,
                        attrs_per_vc=env.attributes_per_vc,
                        access_count=access_count,
                    )


def risk_benchmark(
    recorder: MetricRecorder,
    config: Dict[str, Any],
    risk_rows: List[Dict[str, Any]],
) -> None:
    """在相同风险输入上比较持续风险控制和固定 TTL。

    ``risk_data_source=ton_iot_trace`` 时，风险特征来自真实 ToN_IoT
    网络流记录；攻击标签只负责选择注入记录和标记真值，不参与风险计算。
    未配置该模式时继续保留旧合成轨迹，便于单元测试和回归。
    """

    policy = RiskPolicy()
    data_source_mode = str(
        config.get("risk_data_source", "synthetic")
    ).strip().lower()
    trace_source = (
        TonIoTTraceSource.from_config(config)
        if data_source_mode == "ton_iot_trace"
        else None
    )
    trace_weights = (
        trace_weights_from_config(config)
        if trace_source is not None
        else None
    )
    if trace_source is not None:
        for metric, value in trace_source.detector_metrics.items():
            recorder.add(
                suite="risk_detector_validation",
                scheme="random_forest_binary",
                scenario="held_out_nonoverlapping_blocks",
                metric=metric,
                value=value,
                unit="count" if metric == "evaluation_rows" else "ratio",
                repetition=0,
                seed=int(config["seed"]),
            )
    schemes = [
        get_scheme(name)
        for name in config.get(
            "risk_schemes",
            [
                "bearer_fixed",
                "pop_fixed",
                "adaptive_pop_dual",
                "abl_fixed_ttl",
            ],
        )
    ]
    scenarios = (
        config.get(
            "risk_attack_types",
            ["ddos", "dos", "password", "scanning", "injection", "mitm"],
        )
        if trace_source is not None
        else config.get(
            "risk_scenarios",
            ["normal", "brute_force", "attack_recovery"],
        )
    )
    windows = int(config.get("risk_windows", 60))
    repetitions = int(config.get("risk_repetitions", 3))

    for repetition in range(repetitions):
        scenario_seed = int(config["seed"]) + repetition
        for scenario in scenarios:
            trace_frames: list[TraceRiskWindow] | None = None
            if trace_source is not None:
                trace_frames = trace_source.scenario_frames(
                    str(scenario),
                    windows=windows,
                    seed=scenario_seed,
                )
                machine = RiskStateMachine(policy, weights=trace_weights)
                observations = [
                    machine.update(frame.features)
                    for frame in trace_frames
                ]
            else:
                observations = run_scenario(
                    str(scenario),
                    windows,
                    scenario_seed,
                    policy,
                )
            for scheme in schemes:
                transition_count = 0
                ttl_values: List[int] = []
                restricted_windows = 0
                suspended_windows = 0

                for row_index, observation in enumerate(observations):
                    trace_frame = (
                        trace_frames[row_index]
                        if trace_frames is not None
                        else None
                    )
                    if scheme.continuous_risk:
                        state = observation.state
                        transition = observation.transition
                        score = observation.smoothed_score_bp
                    else:
                        state = "active"
                        transition = "none"
                        score = observations[0].smoothed_score_bp

                    if scheme.adaptive_ttl:
                        ttl = policy.adaptive_ttl_s(score)
                    else:
                        ttl = scheme.fixed_ttl_s
                    if (
                        scheme.continuous_risk
                        and observation.risk_level in {"high", "critical"}
                    ):
                        ttl = 0

                    transition_count += int(transition != "none")
                    restricted_windows += int(state == "restricted")
                    suspended_windows += int(
                        state in {"suspended", "denied"}
                    )
                    ttl_values.append(ttl)
                    risk_rows.append(
                        {
                            "run_id": recorder.run_id,
                            "seed": scenario_seed,
                            "scheme": scheme.name,
                            "scenario": scenario,
                            "window": observation.window,
                            "raw_score_bp": observation.raw_score_bp,
                            "smoothed_score_bp": (
                                observation.smoothed_score_bp
                            ),
                            "risk_level": observation.risk_level,
                            "effective_score_bp": score,
                            "effective_risk_level": policy.level(score),
                            "state": state,
                            "transition": transition,
                            "ttl_s": ttl,
                            "critical_override": (
                                observation.critical_override
                            ),
                            "data_source": (
                                TON_IOT_SOURCE_NAME
                                if trace_source is not None
                                else "synthetic"
                            ),
                            "dataset_sha256": (
                                trace_source.sha256
                                if trace_source is not None
                                else ""
                            ),
                            "phase": (
                                trace_frame.phase
                                if trace_frame is not None
                                else "synthetic"
                            ),
                            "ground_truth_attack": (
                                trace_frame.ground_truth_attack
                                if trace_frame is not None
                                else False
                            ),
                            "attack_fraction": (
                                trace_frame.attack_fraction
                                if trace_frame is not None
                                else 0.0
                            ),
                            "source_row_min": (
                                trace_frame.source_row_min
                                if trace_frame is not None
                                else 0
                            ),
                            "source_row_max": (
                                trace_frame.source_row_max
                                if trace_frame is not None
                                else 0
                            ),
                            "failure_rate_raw": (
                                trace_frame.failure_rate_raw
                                if trace_frame is not None
                                else 0.0
                            ),
                            "request_intensity_raw": (
                                trace_frame.request_intensity_raw
                                if trace_frame is not None
                                else 0.0
                            ),
                            "behavior_drift_raw": (
                                trace_frame.behavior_drift_raw
                                if trace_frame is not None
                                else 0.0
                            ),
                            "categorical_surprise_raw": (
                                trace_frame.categorical_surprise_raw
                                if trace_frame is not None
                                else 0.0
                            ),
                            "destination_fanout_raw": (
                                trace_frame.destination_fanout_raw
                                if trace_frame is not None
                                else 0.0
                            ),
                            "detector_probability_raw": (
                                trace_frame.detector_probability_raw
                                if trace_frame is not None
                                else 0.0
                            ),
                        }
                    )

                for metric, value, unit in (
                    (
                        "risk_state_transitions",
                        transition_count,
                        "count",
                    ),
                    (
                        "restricted_windows",
                        restricted_windows,
                        "count",
                    ),
                    (
                        "suspended_windows",
                        suspended_windows,
                        "count",
                    ),
                    ("mean_effective_ttl_s", statistics.mean(ttl_values), "s"),
                ):
                    recorder.add(
                        suite="risk_simulation",
                        scheme=scheme.name,
                        scenario=scenario,
                        metric=metric,
                        value=value,
                        unit=unit,
                        repetition=repetition,
                        seed=scenario_seed,
                    )


def exposure_benchmark(
    recorder: MetricRecorder,
    config: Dict[str, Any],
) -> None:
    """比较通知可达和分区时的参数化暴露窗口。

    TTL 由 RAC 签发时的初始风险决定；事件后的风险只决定是否产生
    restricted/suspended 通知，绝不会回写已签发 RAC 的原始 TTL。
    每次重复随机化请求相位和控制路径抖动，因此不是重复同一个确定值。
    """

    policy = RiskPolicy()
    schemes = [
        get_scheme(name)
        for name in config.get(
            "exposure_schemes",
            ["bearer_fixed", "adaptive_pop_dual", "abl_fixed_ttl"],
        )
    ]
    initial_scores = config.get(
        "exposure_initial_scores_bp",
        config.get("exposure_scores_bp", [1000, 3000, 4000, 5500]),
    )
    event_score = int(config.get("exposure_event_score_bp", 7000))
    # 主对比必须让风险事件在所有方案中发生于同一绝对时刻。
    # 若按各自 TTL 的百分比触发，短 TTL 和长 TTL 方案会面对不同的
    # 攻击时刻，比较并不公平。旧的 fraction 参数仅作向后兼容。
    configured_elapsed_ms = config.get("exposure_event_elapsed_ms")
    event_elapsed_fraction = float(
        config.get("exposure_event_elapsed_fraction", 0.25)
    )
    if configured_elapsed_ms is None and not 0 <= event_elapsed_fraction < 1:
        raise ValueError("exposure_event_elapsed_fraction must be in [0, 1)")
    request_interval_ms = float(
        config.get("exposure_request_interval_ms", 100)
    )
    monitor_ms = float(
        config.get("exposure_monitor_interval_ms", 1000)
    )
    repetitions = int(config.get("exposure_repetitions", 3))

    for repetition in range(repetitions):
        for initial_score in initial_scores:
            for delivered in (True, False):
                for scheme in schemes:
                    issued_ttl_s = (
                        policy.adaptive_ttl_s(initial_score)
                        if scheme.adaptive_ttl
                        else scheme.fixed_ttl_s
                    )
                    event_level = policy.level(event_score)
                    action_changes = event_level in {
                        "medium",
                        "high",
                        "critical",
                    }
                    effective_delivery = (
                        delivered
                        and scheme.continuous_risk
                        and action_changes
                    )

                    if configured_elapsed_ms is not None:
                        event_elapsed_ms = max(
                            0.0,
                            float(configured_elapsed_ms),
                        )
                    else:
                        event_elapsed_ms = (
                            issued_ttl_s
                            * 1000.0
                            * event_elapsed_fraction
                        )
                    remaining_ttl_ms = max(
                        0.0,
                        issued_ttl_s * 1000.0 - event_elapsed_ms,
                    )
                    rng = random.Random(
                        int(config["seed"])
                        + repetition * 100003
                        + int(initial_score) * 17
                        + sum(ord(ch) for ch in scheme.name)
                        + int(delivered)
                    )
                    phase_ms = rng.random() * request_interval_ms
                    delivery_ms = max(0.0, rng.gauss(50.0, 8.0))
                    score_ms = max(0.01, rng.gauss(0.20, 0.03))
                    decision_ms = max(0.01, rng.gauss(0.10, 0.02))
                    apply_ms = max(0.01, rng.gauss(0.20, 0.03))
                    gate_ms = max(0.01, rng.gauss(0.10, 0.02))

                    result = simulate_exposure(
                        ExposureParameters(
                            remaining_ttl_ms=remaining_ttl_ms,
                            monitor_interval_ms=monitor_ms,
                            score_ms=score_ms,
                            decision_ms=decision_ms,
                            delivery_ms=delivery_ms,
                            apply_ms=apply_ms,
                            gate_ms=gate_ms,
                            request_interval_ms=request_interval_ms,
                            request_phase_ms=phase_ms,
                            clock_skew_ms=100.0,
                            notice_delivered=effective_delivery,
                        )
                    )
                    delivery_name = (
                        "delivered" if delivered else "partition"
                    )
                    scenario = (
                        f"issued_{initial_score}_event_{event_score}_"
                        f"{delivery_name}"
                    )
                    for metric, value, unit in (
                        (
                            "exposure_bound_ms",
                            result.theoretical_bound_ms,
                            "ms",
                        ),
                        (
                            "observed_last_accepted_ms",
                            result.observed_last_accepted_ms,
                            "ms",
                        ),
                        (
                            "accepted_after_event",
                            result.accepted_after_event,
                            "count",
                        ),
                        (
                            "observation_error_ms",
                            result.observation_error_ms,
                            "ms",
                        ),
                    ):
                        recorder.add(
                            suite="exposure_simulation",
                            scheme=scheme.name,
                            scenario=scenario,
                            metric=metric,
                            value=value,
                            unit=unit,
                            repetition=repetition,
                            seed=int(config["seed"]) + repetition,
                            reason=(
                                f"issued_ttl_s={issued_ttl_s};"
                                f"event_elapsed_ms={event_elapsed_ms};"
                                f"event_level={event_level};"
                                f"effective_notice={effective_delivery}"
                            ),
                        )


def network_benchmark(
    env: AnonCredsSSIEnvironment,
    recorder: MetricRecorder,
    config: Dict[str, Any],
) -> None:
    """真实处理时延加参数化网络模型，不执行 sleep。"""

    repetitions = int(config.get("network_repetitions", 3))
    warmup = int(config.get("network_warmup", 0))
    configured_counts = config.get("network_access_counts")
    if configured_counts is None:
        access_counts = [int(config.get("network_access_count", 20))]
    else:
        access_counts = [int(value) for value in configured_counts]
    if any(value < 1 for value in access_counts):
        raise ValueError("network access counts must be at least 1")

    rng = random.Random(int(config["seed"]) + 5000)
    for access_count in access_counts:
        for round_index in range(warmup + repetitions):
            record = round_index >= warmup
            repetition = round_index - warmup
            scheme_order = list(config["baseline_schemes"])
            rng.shuffle(scheme_order)
            for scheme_name in scheme_order:
                scheme = get_scheme(scheme_name)
                session = session_once(env, scheme, access_count)
                for profile_name in config.get(
                    "network_profiles",
                    ["N0_local", "N2_edge", "N4_constrained"],
                ):
                    profile = NETWORK_PROFILES[profile_name]
                    estimate = estimate_network_delay(
                        int(session["endpoint_communication_bytes"]),
                        int(session["round_trips"]),
                        profile,
                        seed=(
                            int(config["seed"])
                            + round_index
                            + access_count * 1009
                        ),
                    )
                    end_to_end = (
                        session["session_total_ms"] + estimate.delay_ms
                    )
                    if not record:
                        continue
                    for metric, value, unit in (
                        (
                            "processing_latency_ms",
                            session["session_total_ms"],
                            "ms",
                        ),
                        (
                            "modeled_network_latency_ms",
                            estimate.delay_ms,
                            "ms",
                        ),
                        (
                            "modeled_end_to_end_ms",
                            end_to_end,
                            "ms",
                        ),
                        (
                            "modeled_retransmissions",
                            estimate.retransmissions,
                            "count",
                        ),
                    ):
                        recorder.add(
                            suite="network_model",
                            scheme=scheme.name,
                            metric=metric,
                            value=value,
                            unit=unit,
                            repetition=repetition,
                            attrs_per_vc=env.attributes_per_vc,
                            access_count=access_count,
                            network_profile=profile_name,
                        )


def _synthetic_auth(
    index: int,
    public_key: str,
    registry_versions: Dict[str, int],
) -> AuthResult:
    context = AccessContext(
        resource_id="sensor/temperature",
        action="read",
        policy_id="policy-v1",
        risk_score_bp=1000,
        risk_level="low",
        epoch=1,
        nonce=f"synthetic-{index}",
        verifier_id="edge-verifier-a",
    )
    return AuthResult(
        pid=f"pid-{index}",
        ephemeral_public_key=public_key,
        disclosed={},
        context=context,
        rbvp_digest=f"digest-{index}",
        registry_dependencies=dict(registry_versions),
    )


def concurrency_benchmark(
    recorder: MetricRecorder,
    config: Dict[str, Any],
) -> None:
    """测量共享 PEP 的轻量 RAC 在线路径并发吞吐。

    该实验不包含每个 Holder 的初始 AnonCreds 证明，不能写成完整系统
    多设备吞吐；它专门回答 RAC 在线执行路径的扩展性。
    """

    scheme = get_scheme("adaptive_pop_dual")
    levels = config.get("concurrency_levels", [1, 10, 50])
    requests_per_worker = int(
        config.get("requests_per_worker", 20)
    )
    repetitions = int(config.get("concurrency_repetitions", 3))
    warmup = int(config.get("concurrency_warmup", 0))
    registry_versions = {
        "revreg:id": 0,
        "revreg:cap": 0,
        "revreg:sta": 0,
    }

    for concurrency in levels:
        for round_index in range(warmup + repetitions):
            record = round_index >= warmup
            repetition = round_index - warmup
            pdp = PDP(scheme)
            pep = PEP(pdp.public_key, scheme)
            sessions: List[DeviceSession] = []
            for worker in range(concurrency):
                key = Ed25519PrivateKey.generate()
                auth = _synthetic_auth(
                    worker,
                    public_key_b64(key.public_key()),
                    registry_versions,
                )
                _, rac = pdp.issue_rac(auth)
                if rac is None:
                    raise RuntimeError("concurrency RAC issue failed")
                sessions.append(DeviceSession(key, rac, scheme))

            latencies: List[float] = []
            barrier = threading.Barrier(concurrency)

            def worker(session: DeviceSession) -> tuple[int, list[float]]:
                accepted = 0
                local_latencies: List[float] = []
                barrier.wait()
                for _ in range(requests_per_worker):
                    start = time.perf_counter_ns()
                    request = session.make_request(
                        "sensor/temperature",
                        "read",
                    )
                    effect, _ = pep.verify_and_enforce(
                        request,
                        registry_versions,
                    )
                    local_latencies.append(_ms(start))
                    accepted += int(
                        effect in {"permit", "limited_permit"}
                    )
                return accepted, local_latencies

            with PeakRSSMonitor() as memory_monitor:
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=concurrency
                ) as executor:
                    # 线程池先创建，再开始记录批处理时延。
                    warm_barrier = threading.Barrier(concurrency)
                    list(
                        executor.map(
                            lambda _: warm_barrier.wait(),
                            range(concurrency),
                        )
                    )
                    cpu_start = time.process_time_ns()
                    wall_start = time.perf_counter_ns()
                    results = list(executor.map(worker, sessions))
                    wall_ms = _ms(wall_start)
                    cpu_ms = (
                        time.process_time_ns() - cpu_start
                    ) / 1_000_000.0
            accepted = sum(result[0] for result in results)
            for _, local in results:
                latencies.extend(local)
            total_requests = concurrency * requests_per_worker
            successful_throughput = (
                accepted / (wall_ms / 1000.0)
                if wall_ms > 0
                else 0.0
            )
            submitted_throughput = (
                total_requests / (wall_ms / 1000.0)
                if wall_ms > 0
                else 0.0
            )
            p95 = _nearest_rank(latencies, 95)
            p99 = _nearest_rank(latencies, 99)
            peak_rss_delta = memory_monitor.delta_bytes

            if not record:
                continue

            for metric, value, unit in (
                (
                    "successful_throughput_requests_per_s",
                    successful_throughput,
                    "requests/s",
                ),
                (
                    "submitted_throughput_requests_per_s",
                    submitted_throughput,
                    "requests/s",
                ),
                (
                    "mean_request_path_latency_ms",
                    statistics.mean(latencies),
                    "ms",
                ),
                ("p95_request_latency_ms", p95, "ms"),
                ("p99_request_latency_ms", p99, "ms"),
                ("batch_wall_ms", wall_ms, "ms"),
                ("batch_cpu_ms", cpu_ms, "ms"),
                ("peak_rss_delta_bytes", peak_rss_delta, "bytes"),
                ("success_rate", accepted / total_requests, "ratio"),
            ):
                recorder.add(
                    suite="concurrency_rac_path",
                    scheme=scheme.name,
                    metric=metric,
                    value=value,
                    unit=unit,
                    repetition=repetition,
                    concurrency=concurrency,
                    success=accepted == total_requests,
                )


def dependency_scale_benchmark(
    recorder: MetricRecorder,
    config: Dict[str, Any],
) -> None:
    """测量注册表级 RAC 联动扫描、签名通知和保守连带重认证。"""

    scheme = get_scheme("adaptive_pop_dual")
    repetitions = int(config.get("dependency_repetitions", 3))
    warmup = int(config.get("dependency_warmup", 0))
    counts = config.get("active_rac_counts", [100, 1000])
    target_fractions = [
        float(value)
        for value in config.get(
            "dependency_target_fractions",
            [0.5],
        )
    ]

    for active_count in counts:
        for target_fraction in target_fractions:
            target_count = max(
                1,
                min(
                    int(active_count),
                    int(round(int(active_count) * target_fraction)),
                ),
            )
            for round_index in range(warmup + repetitions):
                record = round_index >= warmup
                repetition = round_index - warmup
                pdp = PDP(scheme)
                pep = PEP(pdp.public_key, scheme)

                # 构造内部索引，不把预填充耗时混入 cascade 指标。
                for index in range(int(active_count)):
                    rac_id = f"scale-rac-{index}"
                    registry_id = (
                        "revreg:target"
                        if index < target_count
                        else "revreg:unrelated"
                    )
                    pdp.active_racs[rac_id] = RAC(
                        body={
                            "rac_id": rac_id,
                            "expires_at": now_s() + 3600,
                        },
                        signature="",
                    )
                    pdp.rac_dependencies[rac_id] = {registry_id: 0}
                    pdp.state_sequences[rac_id] = 0

                start = time.perf_counter_ns()
                notices = pdp.cascade_registry_updates(
                    {
                        "revreg:target": 1,
                        "revreg:unrelated": 0,
                    }
                )
                lookup_ms = _ms(start)

                start = time.perf_counter_ns()
                applied, _ = pep.apply_notices(notices)
                apply_ms = _ms(start)
                total_ms = lookup_ms + apply_ms

                if not record:
                    continue

                # 目标注册表中只有一张凭证被真正撤销，但标准 AnonCreds
                # 无法从匿名呈现恢复其索引，所以其余会话是保守连带重认证。
                collateral = max(0, len(notices) - 1)
                for metric, value, unit in (
                    ("registry_cascade_notice_ms", lookup_ms, "ms"),
                    ("registry_cascade_apply_ms", apply_ms, "ms"),
                    ("registry_cascade_total_ms", total_ms, "ms"),
                    ("registry_cascade_affected_racs", len(notices), "count"),
                    ("registry_cascade_applied_racs", applied, "count"),
                    ("conservative_collateral_reauth", collateral, "count"),
                ):
                    recorder.add(
                        suite="dependency_scale",
                        scheme=scheme.name,
                        metric=metric,
                        value=value,
                        unit=unit,
                        repetition=repetition,
                        active_racs=int(active_count),
                        dependency_target_fraction=target_fraction,
                        success=applied == len(notices),
                    )


def soft_revocation_benchmark(
    env: AnonCredsSSIEnvironment,
    recorder: MetricRecorder,
    config: Dict[str, Any],
) -> None:
    """真实测量签名通知、PEP验签更新和下一请求阻断。

    RBVP生成与RAC签发只用于准备一条 fresh 会话，不计入软撤销计时。
    """

    scheme = get_scheme("adaptive_pop_dual")
    warmup = int(config.get("soft_revocation_warmup", 1))
    repetitions = int(config.get("soft_revocation_repetitions", 5))
    for index in range(warmup + repetitions):
        context, rbvp_session, auth = _create_verified_rbvp(
            env,
            scheme,
        )
        pdp = PDP(scheme)
        _, rac = pdp.issue_rac(auth)
        if rac is None:
            env.release_rbvp(rbvp_session.rbvp)
            raise RuntimeError("soft-revocation RAC issue failed")
        pep = PEP(pdp.public_key, scheme)
        device = DeviceSession(
            rbvp_session.ephemeral_private_key,
            rac,
            scheme,
        )
        request = device.make_request(
            context.resource_id,
            context.action,
        )

        end_to_end_start = time.perf_counter_ns()
        issue_start = time.perf_counter_ns()
        notice = pdp.issue_soft_revocation_notice(
            rac.body["rac_id"],
            status="suspended",
        )
        issue_ms = _ms(issue_start)

        apply_start = time.perf_counter_ns()
        applied, apply_reason = pep.apply_state_notice(notice)
        apply_ms = _ms(apply_start)
        if not applied:
            env.release_rbvp(rbvp_session.rbvp)
            raise RuntimeError(
                f"soft-revocation notice failed: {apply_reason}"
            )

        enforce_start = time.perf_counter_ns()
        effect, enforce_reason = pep.verify_and_enforce(
            request,
            env.registry_versions,
        )
        enforce_ms = _ms(enforce_start)
        end_to_end_ms = _ms(end_to_end_start)
        if effect not in {"suspend", "reauth", "deny"}:
            env.release_rbvp(rbvp_session.rbvp)
            raise RuntimeError(
                f"soft revocation not enforced: {effect}/{enforce_reason}"
            )

        if index >= warmup:
            repetition = index - warmup
            for metric, value in (
                ("soft_notice_issue_ms", issue_ms),
                ("soft_notice_apply_ms", apply_ms),
                ("soft_enforcement_check_ms", enforce_ms),
                ("soft_local_end_to_end_ms", end_to_end_ms),
            ):
                recorder.add(
                    suite="soft_revocation",
                    scheme=scheme.name,
                    metric=metric,
                    value=value,
                    unit="ms",
                    repetition=repetition,
                    attrs_per_vc=env.attributes_per_vc,
                    success=True,
                    reason=enforce_reason,
                )
        env.release_rbvp(rbvp_session.rbvp)


def _run_hard_revocation_child(
    attrs: int,
    capacity: int,
    vc_type: str,
) -> Dict[str, Any]:
    command = [
        sys.executable,
        "-m",
        "ssi_rac.revocation_child",
        "--attrs",
        str(attrs),
        "--capacity",
        str(capacity),
        "--vc-type",
        vc_type,
    ]
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    lines = [
        line.strip()
        for line in completed.stdout.splitlines()
        if line.strip()
    ]
    if not lines:
        raise RuntimeError("hard revocation child returned no JSON")
    payload = json.loads(lines[-1])
    required = {
        "status_list_update_ms",
        "target_holder_witness_update_ms",
        "control_holder_witness_update_ms",
        "state_signature_ms",
        "rm_state_verify_ms",
        "local_two_holder_update_total_ms",
        "local_total_with_cascade_ms",
        "cascade_lookup_ms",
        "cascade_apply_ms",
        "cascade_notice_count",
        "cascade_applied_count",
        "old_rac_blocked",
        "revoked_verifier_blocked",
        "control_verifier_accepted",
    }
    missing = sorted(required - set(payload))
    if missing:
        raise RuntimeError(
            f"hard revocation child missing fields {missing}; "
            f"stderr={completed.stderr[-1000:]}"
        )
    return payload


def hard_revocation_benchmark(
    recorder: MetricRecorder,
    config: Dict[str, Any],
) -> None:
    attrs = int(config["attributes_per_vc"][0])
    capacity = int(config["revocation_capacity"])
    warmup = int(config.get("hard_revocation_warmup", 0))
    repetitions = int(
        config.get("hard_revocation_repetitions", 1)
    )
    vc_types = config.get(
        "hard_revocation_vc_types",
        list(VC_TYPES),
    )
    numeric_keys = (
        "status_list_update_ms",
        "target_holder_witness_update_ms",
        "control_holder_witness_update_ms",
        "state_signature_ms",
        "rm_state_verify_ms",
        "rm_status_and_signature_ms",
        "local_two_holder_update_total_ms",
        "cascade_lookup_ms",
        "cascade_apply_ms",
        "local_total_with_cascade_ms",
        "cascade_notice_count",
        "revoked_holder_generation_ms",
        "revoked_verification_ms",
        "control_generation_ms",
        "control_verification_ms",
    )

    for vc_type in vc_types:
        for index in range(warmup + repetitions):
            payload = _run_hard_revocation_child(
                attrs,
                capacity,
                vc_type,
            )
            if index < warmup:
                continue
            repetition = index - warmup
            prefix = vc_type.lower()
            for key in numeric_keys:
                unit = "count" if key.endswith("_count") else "ms"
                recorder.add(
                    suite="hard_revocation",
                    scheme="adaptive_pop_dual",
                    metric=f"{prefix}_{key}",
                    value=float(payload[key]),
                    unit=unit,
                    repetition=repetition,
                    attrs_per_vc=attrs,
                    revocation_capacity=capacity,
                    success=(
                        payload["rm_state_accepted"]
                        and
                        payload["revoked_verifier_blocked"]
                        and payload["control_verifier_accepted"]
                        and payload["old_rac_blocked"]
                        and payload["cascade_applied_count"]
                        == payload["cascade_notice_count"]
                    ),
                    reason=(
                        f"revoked={payload['revoked_reason']};"
                        f"control={payload['control_reason']};"
                        f"rac={payload['old_rac_reason']}"
                    ),
                )


def _record_attack(
    rows: List[Dict[str, Any]],
    run_id: str,
    seed: int,
    scheme: str,
    attack: str,
    repetition: int,
    accepted: bool,
    expected_accepted: bool,
    reason: str,
) -> None:
    rows.append(
        {
            "run_id": run_id,
            "seed": seed,
            "scheme": scheme,
            "attack": attack,
            "repetition": repetition,
            "accepted": accepted,
            "expected_accepted": expected_accepted,
            "pass": accepted == expected_accepted,
            "reason": reason,
        }
    )


def _substituted_rbvp(
    env: AnonCredsSSIEnvironment,
    original: RBVPSession,
) -> RBVP:
    attacker_key = Ed25519PrivateKey.generate()
    attacker_epk = public_key_b64(attacker_key.public_key())
    rbvp = RBVP(
        pid=original.rbvp.pid,
        ephemeral_public_key=attacker_epk,
        context=original.rbvp.context,
        revocation_timestamp=original.rbvp.revocation_timestamp,
        registry_versions=dict(
            original.rbvp.registry_versions
        ),
        presentation=original.rbvp.presentation,
        holder_signature="",
    )
    rbvp.holder_signature = sign_b64(
        attacker_key,
        env._pop_message(
            rbvp.context,
            rbvp.pid,
            rbvp.ephemeral_public_key,
            rbvp.presentation,
            rbvp.registry_versions,
            rbvp.revocation_timestamp,
        ),
    )
    return rbvp


def attack_benchmark(
    recorder: MetricRecorder,
    config: Dict[str, Any],
    attack_rows: List[Dict[str, Any]],
) -> None:
    """保存实际攻击接受率，而不是只打印“测试通过”。"""

    repetitions = int(config.get("attack_repetitions", 1))
    scheme_names = list(
        dict.fromkeys(
            list(config["baseline_schemes"])
            + list(config["ablation_schemes"])
        )
    )

    for repetition in range(repetitions):
        seed = int(config["seed"]) + repetition
        env = AnonCredsSSIEnvironment(
            attributes_per_vc=int(config["attributes_per_vc"][0]),
            revocation_capacity=int(config["revocation_capacity"]),
            holder_count=2,
        )

        # 1. 所有方案都应拒绝 RBVP challenge 重放。
        for scheme_name in scheme_names:
            scheme = get_scheme(scheme_name)
            context = env.new_context()
            session = env.generate_rbvp(
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            first_ok, _, first_reason = env.verify_rbvp(
                session.rbvp,
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            if not first_ok:
                env.release_rbvp(session.rbvp)
                raise RuntimeError(
                    f"attack precondition RBVP failed: {first_reason}"
                )
            replay_ok, _, replay_reason = env.verify_rbvp(
                session.rbvp,
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "rbvp_replay",
                repetition,
                accepted=replay_ok,
                expected_accepted=False,
                reason=replay_reason,
            )

            env.release_rbvp(session.rbvp)

        # 2. 不同 link secret 的三类凭证不能拼接。
        mixed_context = env.new_context()
        mixed_valid = env.mixed_holder_presentation_is_valid(
            mixed_context,
            bind_proof_context=True,
        )
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            "adaptive_pop_dual",
            "mixed_holder_credentials",
            repetition,
            accepted=mixed_valid,
            expected_accepted=False,
            reason="presentation_valid" if mixed_valid else "link_secret_mismatch",
        )

        # 3. A1 的 proof 未绑定 epk，可被替换并由攻击者重新签名。
        for scheme_name in (
            "adaptive_pop_dual",
            "abl_no_context_binding",
        ):
            scheme = get_scheme(scheme_name)
            context = env.new_context()
            session = env.generate_rbvp(
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            substituted = _substituted_rbvp(env, session)
            accepted, _, reason = env.verify_rbvp(
                substituted,
                context,
                bind_proof_context=scheme.bind_proof_context,
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "epk_substitution_and_resign",
                repetition,
                accepted=accepted,
                expected_accepted=not scheme.bind_proof_context,
                reason=reason,
            )
            env.release_rbvp(session.rbvp)

        # 4. raw 文本与 encoded 值不一致必须在业务层拒绝。
        scheme = get_scheme("adaptive_pop_dual")
        raw_context = env.new_context()
        raw_session = env.generate_rbvp(raw_context)
        data = raw_session.rbvp.presentation.to_dict()
        revealed = data["requested_proof"]["revealed_attrs"]
        first_referent = next(iter(revealed))
        revealed[first_referent]["raw"] = "tampered-raw"
        tampered_presentation = Presentation.load(data)
        tampered_rbvp = RBVP(
            pid=raw_session.rbvp.pid,
            ephemeral_public_key=(
                raw_session.rbvp.ephemeral_public_key
            ),
            context=raw_context,
            revocation_timestamp=(
                raw_session.rbvp.revocation_timestamp
            ),
            registry_versions=dict(
                raw_session.rbvp.registry_versions
            ),
            presentation=tampered_presentation,
            holder_signature="",
        )
        tampered_rbvp.holder_signature = sign_b64(
            raw_session.ephemeral_private_key,
            env._pop_message(
                raw_context,
                tampered_rbvp.pid,
                tampered_rbvp.ephemeral_public_key,
                tampered_presentation,
                tampered_rbvp.registry_versions,
                tampered_rbvp.revocation_timestamp,
            ),
        )
        raw_accepted, _, raw_reason = env.verify_rbvp(
            tampered_rbvp,
            raw_context,
        )
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            scheme.name,
            "revealed_raw_tamper",
            repetition,
            accepted=raw_accepted,
            expected_accepted=False,
            reason=raw_reason,
        )
        env.release_rbvp(tampered_rbvp)
        env.release_rbvp(raw_session.rbvp)

        # 5. pid 或策略上下文字段替换后，即使重新做PoP也不能复用proof。
        for attack_name, mutate in (
            (
                "pid_substitution",
                lambda current: (
                    "attacker-session-pid",
                    current.context,
                ),
            ),
            (
                "policy_context_substitution",
                lambda current: (
                    current.pid,
                    replace(current.context, policy_id="policy-v2"),
                ),
            ),
        ):
            bind_context = env.new_context()
            bind_session = env.generate_rbvp(bind_context)
            mutated_pid, mutated_context = mutate(bind_session.rbvp)
            mutated = RBVP(
                pid=mutated_pid,
                ephemeral_public_key=(
                    bind_session.rbvp.ephemeral_public_key
                ),
                context=mutated_context,
                revocation_timestamp=(
                    bind_session.rbvp.revocation_timestamp
                ),
                registry_versions=dict(
                    bind_session.rbvp.registry_versions
                ),
                presentation=bind_session.rbvp.presentation,
                holder_signature="",
            )
            mutated.holder_signature = sign_b64(
                bind_session.ephemeral_private_key,
                env._pop_message(
                    mutated.context,
                    mutated.pid,
                    mutated.ephemeral_public_key,
                    mutated.presentation,
                    mutated.registry_versions,
                    mutated.revocation_timestamp,
                ),
            )
            accepted, _, reason = env.verify_rbvp(
                mutated,
                mutated_context,
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                "adaptive_pop_dual",
                attack_name,
                repetition,
                accepted=accepted,
                expected_accepted=False,
                reason=reason,
            )
            env.release_rbvp(bind_session.rbvp)

        # 6. 令牌盗用、字段篡改、跨资源、过期和请求重放。
        token_setups: Dict[
            str,
            tuple[
                PDP,
                PEP,
                AccessContext,
                RBVPSession,
                RAC,
            ],
        ] = {}
        for scheme_name in scheme_names:
            scheme = get_scheme(scheme_name)
            if not scheme.uses_token:
                continue
            context, session, auth = _create_verified_rbvp(
                env,
                scheme,
            )
            pdp = PDP(scheme)
            _, rac = pdp.issue_rac(auth)
            if rac is None:
                raise RuntimeError("attack token issue failed")
            pep = PEP(pdp.public_key, scheme)
            token_setups[scheme_name] = (
                pdp,
                pep,
                context,
                session,
                rac,
            )

            attacker_key = Ed25519PrivateKey.generate()
            stolen = DeviceSession(
                attacker_key if scheme.pop_bound else None,
                rac,
                scheme,
            ).make_request(context.resource_id, context.action)
            effect, reason = pep.verify_and_enforce(
                stolen,
                env.registry_versions,
            )
            accepted = effect in {"permit", "limited_permit"}
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "stolen_token_new_request",
                repetition,
                accepted=accepted,
                expected_accepted=not scheme.pop_bound,
                reason=reason,
            )

            tampered = tamper_rac(
                rac,
                "resources",
                ["plc/control"],
            )
            tampered_request = DeviceSession(
                session.ephemeral_private_key,
                tampered,
                scheme,
            ).make_request("plc/control", "read")
            tamper_effect, tamper_reason = PEP(
                pdp.public_key,
                scheme,
            ).verify_and_enforce(
                tampered_request,
                env.registry_versions,
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "token_field_tamper",
                repetition,
                accepted=tamper_effect
                in {"permit", "limited_permit"},
                expected_accepted=False,
                reason=tamper_reason,
            )

            cross = DeviceSession(
                session.ephemeral_private_key,
                rac,
                scheme,
            ).make_request("plc/control", "read")
            cross_effect, cross_reason = PEP(
                pdp.public_key,
                scheme,
            ).verify_and_enforce(
                cross,
                env.registry_versions,
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "cross_resource_token",
                repetition,
                accepted=cross_effect in {"permit", "limited_permit"},
                expected_accepted=False,
                reason=cross_reason,
            )

            replay_pep = PEP(pdp.public_key, scheme)
            legitimate = DeviceSession(
                session.ephemeral_private_key,
                rac,
                scheme,
            ).make_request(context.resource_id, context.action)
            first_effect, first_request_reason = replay_pep.verify_and_enforce(
                legitimate,
                env.registry_versions,
            )
            if first_effect not in {"permit", "limited_permit"}:
                raise RuntimeError(
                    "attack precondition request failed: "
                    f"{first_effect}/{first_request_reason}"
                )
            replay_effect, replay_reason = (
                replay_pep.verify_and_enforce(
                    legitimate,
                    env.registry_versions,
                )
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "access_request_replay",
                repetition,
                accepted=replay_effect in {"permit", "limited_permit"},
                expected_accepted=False,
                reason=replay_reason,
            )

            expired_request = DeviceSession(
                session.ephemeral_private_key,
                rac,
                scheme,
            ).make_request(
                context.resource_id,
                context.action,
                timestamp=int(rac.body["expires_at"]),
            )
            expired_effect, expired_reason = PEP(
                pdp.public_key,
                scheme,
            ).verify_and_enforce(
                expired_request,
                env.registry_versions,
                now=int(rac.body["expires_at"]),
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "expired_token",
                repetition,
                accepted=expired_effect
                in {"permit", "limited_permit"},
                expected_accepted=False,
                reason=expired_reason,
            )

            valid_notice = pdp.issue_soft_revocation_notice(
                rac.body["rac_id"],
                status="suspended",
            )
            forged_notice = SoftRevocationNotice(
                body={
                    **valid_notice.body,
                    "status": "active",
                    "notice_nonce": random_nonce_hex(16),
                },
                signature=valid_notice.signature,
            )
            forged_ok, forged_reason = PEP(
                pdp.public_key,
                scheme,
            ).apply_state_notice(forged_notice)
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "forged_state_notice",
                repetition,
                accepted=forged_ok,
                expected_accepted=False,
                reason=forged_reason,
            )

            # 合法令牌不能被转发给同一信任域中的另一个PEP。
            audience_request = DeviceSession(
                session.ephemeral_private_key,
                rac,
                scheme,
            ).make_request(
                context.resource_id,
                context.action,
                payload={"sensor": "temperature", "sample": 1},
            )
            audience_effect, audience_reason = PEP(
                pdp.public_key,
                scheme,
                local_audience="edge-verifier-b",
            ).verify_and_enforce(
                audience_request,
                env.registry_versions,
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "cross_audience_token_forward",
                repetition,
                accepted=audience_effect in {"permit", "limited_permit"},
                expected_accepted=False,
                reason=audience_reason,
            )

            # PEP从实际负载重算SHA-256，不能只相信请求中的body_hash字段。
            payload_request = DeviceSession(
                session.ephemeral_private_key,
                rac,
                scheme,
            ).make_request(
                context.resource_id,
                context.action,
                payload={"command": "read", "value": 1},
            )
            payload_effect, payload_reason = PEP(
                pdp.public_key,
                scheme,
            ).verify_and_enforce(
                payload_request,
                env.registry_versions,
                actual_body={"command": "read", "value": 999},
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "request_payload_tamper",
                repetition,
                accepted=payload_effect in {"permit", "limited_permit"},
                expected_accepted=False,
                reason=payload_reason,
            )

        # 6. stateSeq 阻止较旧但签名有效的 active 通知回滚。
        for scheme_name in (
            "adaptive_pop_dual",
            "abl_no_state_sequence",
        ):
            pdp, _, _, session, rac = token_setups[scheme_name]
            scheme = get_scheme(scheme_name)
            pep = PEP(pdp.public_key, scheme)
            old_active = pdp.issue_state_notice(
                rac.body["rac_id"],
                "active",
                "old_active",
            )
            newer_suspend = pdp.issue_state_notice(
                rac.body["rac_id"],
                "suspended",
                "newer_suspend",
            )
            newer_applied, newer_reason = pep.apply_state_notice(
                newer_suspend
            )
            if not newer_applied:
                raise RuntimeError(
                    f"newer state notice failed: {newer_reason}"
                )
            rollback_ok, rollback_reason = pep.apply_state_notice(
                old_active
            )
            accepted = (
                rollback_ok
                and pep.rac_status[rac.body["rac_id"]] == "active"
            )
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "signed_state_rollback",
                repetition,
                accepted=accepted,
                expected_accepted=not scheme.enforce_state_sequence,
                reason=rollback_reason,
            )

        # 7. 保留一份旧撤销状态下、尚未验证的RBVP，用于回滚测试。
        stale_context = env.new_context()
        stale_session = env.generate_rbvp(stale_context, device_index=0)

        # 8. 硬撤销后旧 RAC：完整联动拒绝，A4/B2/B3 可用至过期。
        env.hard_revoke("Sta", target_device_index=0)

        stale_ok, _, stale_reason = env.verify_rbvp(
            stale_session.rbvp,
            stale_context,
        )
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            "adaptive_pop_dual",
            "stale_revocation_state_rollback",
            repetition,
            accepted=stale_ok,
            expected_accepted=False,
            reason=stale_reason,
        )

        revoked_context = env.new_context()
        revoked_session = env.generate_rbvp(
            revoked_context,
            device_index=0,
        )
        revoked_ok, _, revoked_reason = env.verify_rbvp(
            revoked_session.rbvp,
            revoked_context,
        )
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            "adaptive_pop_dual",
            "revoked_vc_new_rbvp",
            repetition,
            accepted=revoked_ok,
            expected_accepted=False,
            reason=revoked_reason,
        )
        for scheme_name, setup in token_setups.items():
            _, _, context, session, rac = setup
            scheme = get_scheme(scheme_name)
            request = DeviceSession(
                session.ephemeral_private_key,
                rac,
                scheme,
            ).make_request(context.resource_id, context.action)
            effect, reason = PEP(
                setup[0].public_key,
                scheme,
            ).verify_and_enforce(
                request,
                env.registry_versions,
            )
            accepted = effect in {"permit", "limited_permit"}
            _record_attack(
                attack_rows,
                recorder.run_id,
                seed,
                scheme_name,
                "old_token_after_vc_hard_revoke",
                repetition,
                accepted=accepted,
                expected_accepted=not scheme.vc_rac_link,
                reason=reason,
            )

        # 9. RM状态签名和摘要阻止篡改，单调接收器阻止旧状态回滚。
        first_signed_state = env.latest_signed_revocation_state()
        receiver = RevocationStateReceiver(
            env.revocation_manager_public_key,
            expected_registry_ids=set(env.registry_versions),
        )
        accepted_first, first_reason = receiver.accept(
            first_signed_state,
            status_lists_by_registry={
                art.rev_reg_id: art.status_list
                for art in env.artifacts.values()
            },
        )
        if not accepted_first:
            raise RuntimeError(
                f"attack precondition signed state failed: {first_reason}"
            )
        tampered_payload = copy.deepcopy(first_signed_state.payload)
        tampered_payload["versions"] = {
            key: int(value) + 1
            for key, value in tampered_payload["versions"].items()
        }
        tampered_state = SignedRevocationState(
            payload=tampered_payload,
            signature=first_signed_state.signature,
        )
        tampered_ok, tampered_reason = receiver.accept(tampered_state)
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            "adaptive_pop_dual",
            "forged_revocation_state",
            repetition,
            accepted=tampered_ok,
            expected_accepted=False,
            reason=tampered_reason,
        )

        env.hard_revoke("Cap", target_device_index=0)
        second_signed_state = env.latest_signed_revocation_state()
        second_ok, second_reason = receiver.accept(
            second_signed_state,
            status_lists_by_registry={
                art.rev_reg_id: art.status_list
                for art in env.artifacts.values()
            },
        )
        if not second_ok:
            raise RuntimeError(
                f"newer signed state failed: {second_reason}"
            )
        rollback_ok, rollback_reason = receiver.accept(first_signed_state)
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            "adaptive_pop_dual",
            "signed_revocation_state_rollback",
            repetition,
            accepted=rollback_ok,
            expected_accepted=False,
            reason=rollback_reason,
        )

        # 10. 完整方案真正执行RAC中的每分钟限频义务。
        pdp, _, context, session, rac = token_setups[
            "adaptive_pop_dual"
        ]
        rate_pep = PEP(pdp.public_key, "adaptive_pop_dual")
        rate_device = DeviceSession(
            session.ephemeral_private_key,
            rac,
            "adaptive_pop_dual",
        )
        fixed_time = int(rac.body["issued_at"])
        final_effect = ""
        final_reason = ""
        limit = int(
            rac.body.get("obligation", {}).get(
                "max_rate_per_minute",
                120,
            )
        )
        for _ in range(limit + 1):
            rate_request = rate_device.make_request(
                context.resource_id,
                context.action,
                timestamp=fixed_time,
                payload={"sample": "rate-test"},
            )
            final_effect, final_reason = rate_pep.verify_and_enforce(
                rate_request,
                dict(rac.body["registry_dependencies"]),
                now=fixed_time,
            )
        _record_attack(
            attack_rows,
            recorder.run_id,
            seed,
            "adaptive_pop_dual",
            "rate_limit_exceeded",
            repetition,
            accepted=final_effect in {"permit", "limited_permit"},
            expected_accepted=False,
            reason=final_reason,
        )

        for _, _, _, session, _ in token_setups.values():
            env.release_rbvp(session.rbvp)
        env.release_rbvp(stale_session.rbvp)
        env.release_rbvp(revoked_session.rbvp)


def write_csv(
    path: str,
    rows: List[Dict[str, Any]],
    fieldnames: List[str],
) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def prepare_output_dir(output_dir: str) -> None:
    """删除同一输出目录中已知的旧流水线产物。

    只删除本项目生成的固定文件名和编号图，不触碰其他用户文件。
    """

    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    known = {
        "raw_metrics.csv",
        "attack_results.csv",
        "risk_timeline.csv",
        "environment.json",
        "summary.csv",
        "failure_summary.csv",
        "pairwise_statistics.csv",
        "attack_summary.csv",
        "RESULTS_README.txt",
        # 旧版图名，防止重跑后误认。
        "soft_revocation_latency.png",
        "hard_revocation_latency.png",
        "hard_revocation_breakdown.png",
        "session_latency_vs_accesses.png",
        "session_communication_vs_accesses.png",
        "mean_latency_per_access.png",
        "rbvp_component_latency.png",
        "rac_component_latency.png",
        "attribute_scaling.png",
    }
    for name in known:
        path = root / name
        if path.is_file():
            path.unlink()
    for pattern in ("0[1-9]_*.png", "1[0-9]_*.png"):
        for path in root.glob(pattern):
            if path.is_file():
                path.unlink()


def _safe_version(package: str) -> str:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def write_environment(
    output_dir: str,
    run_id: str,
    config: Dict[str, Any],
) -> None:
    data = {
        "run_id": run_id,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source_package_version": source_version,
        "source_entry_file": str(Path(__file__).resolve()),
        "python": sys.version,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "logical_cpu_count": os.cpu_count(),
        "memory_bytes": psutil.virtual_memory().total,
        "container_cpu_limit": os.getenv("CPU_LIMIT", "host"),
        "container_memory_limit": os.getenv("MEMORY_LIMIT", "host"),
        "packages": {
            package: _safe_version(package)
            for package in (
                "anoncreds",
                "cryptography",
                "numpy",
                "pandas",
                "matplotlib",
                "psutil",
                "scipy",
            )
        },
        "config": config,
        "method_boundaries": {
            "real_measurement": [
                "AnonCreds CL issuance/presentation/verification",
                "CL_ACCUM status and witness update",
                "Ed25519 signing and verification",
                "local PDP/PEP execution",
            ],
            "parameterized_simulation": [
                "network RTT/bandwidth/loss",
                "exposure-window virtual clock",
                "Docker resource constraints when selected",
            ],
            "trace_driven_input": (
                [
                    "ToN_IoT lab-captured network-flow records",
                    "controlled normal-attack-recovery injection schedule",
                    "logical fixed-size monitoring windows without wall-clock timestamps",
                ]
                if str(config.get("risk_data_source", "synthetic")).lower()
                == "ton_iot_trace"
                else ["synthetic risk trajectories"]
            ),
            "limitations": [
                "No physical IIoT device is used.",
                "AnonCreds nonce interface limits the proof challenge to 80 bits.",
                "VC-RAC linkage is revocation-registry level, not hidden-index level.",
                "Registry-level linkage may conservatively reauthenticate unaffected sessions.",
                "Network results are modeled unless external netem is used.",
                (
                    "The ToN_IoT train/test network subset has no wall-clock "
                    "timestamps; risk latency is therefore reported in logical "
                    "monitoring windows."
                    if str(config.get("risk_data_source", "synthetic")).lower()
                    == "ton_iot_trace"
                    else "Risk inputs are synthetic."
                ),
            ],
        },
    }
    with open(
        os.path.join(output_dir, "environment.json"),
        "w",
        encoding="utf-8",
    ) as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the enhanced SSI-RAC experiment suite"
    )
    parser.add_argument(
        "--config",
        default="configs/quick.json",
    )
    parser.add_argument(
        "--output",
        default=None,
    )
    parser.add_argument(
        "--suites",
        nargs="*",
        default=None,
        help="optional subset of suites",
    )
    args = parser.parse_args()

    config = load_config(args.config)
    output_dir = args.output or config.get(
        "output_dir",
        "results_quick",
    )
    prepare_output_dir(output_dir)
    run_id = str(uuid.uuid4())
    recorder = MetricRecorder(
        run_id,
        int(config["seed"]),
        config,
    )
    attack_rows: List[Dict[str, Any]] = []
    risk_rows: List[Dict[str, Any]] = []
    selected = set(
        args.suites
        or config.get(
            "suites",
            [
                "lifecycle",
                "components",
                "sessions",
                "ablations",
                "risk",
                "risk_loop",
                "exposure",
                "network",
                "concurrency",
                "full_auth_concurrency",
                "dependency",
                "revocation",
                "attacks",
            ],
        )
    )

    if "lifecycle" in selected:
        print("[1/13] Cold setup, issuance, storage and sampled peak RSS")
        lifecycle_benchmark(recorder, config)

    # 属性扩展只用于组件；会话等综合实验使用最小属性规模避免全因子爆炸。
    base_env: Optional[AnonCredsSSIEnvironment] = None
    if "components" in selected:
        print("[2/13] Component and attribute-scaling benchmarks")
        for attrs in config["attributes_per_vc"]:
            env = AnonCredsSSIEnvironment(
                int(attrs),
                int(config["revocation_capacity"]),
                holder_count=2,
            )
            component_benchmark(
                env,
                recorder,
                int(config["warmup"]),
                int(config["repetitions"]),
            )
            if base_env is None:
                base_env = env

    if base_env is None and selected & {
        "sessions",
        "ablations",
        "network",
        "risk_loop",
        "revocation",
    }:
        base_env = AnonCredsSSIEnvironment(
            int(config["attributes_per_vc"][0]),
            int(config["revocation_capacity"]),
            holder_count=2,
        )

    if "sessions" in selected and base_env is not None:
        print("[3/13] Four-scheme fair session baselines")
        session_benchmark(
            base_env,
            recorder,
            config.get("baseline_schemes", BASELINE_SCHEMES),
            config["access_counts"],
            int(config["warmup"]),
            int(config["repetitions"]),
            suite="session_baselines",
            seed=int(config["seed"]),
        )

    if "ablations" in selected and base_env is not None:
        print("[4/13] Ablation performance")
        session_benchmark(
            base_env,
            recorder,
            config.get("ablation_schemes", ABLATION_SCHEMES),
            config.get(
                "ablation_access_counts",
                config["access_counts"],
            ),
            int(config.get("ablation_warmup", config["warmup"])),
            int(
                config.get(
                    "ablation_repetitions",
                    config["repetitions"],
                )
            ),
            suite="ablation_performance",
            seed=int(config["seed"]) + 1000,
        )

    if "risk" in selected:
        print("[5/13] Trace-driven continuous-risk scenarios")
        risk_benchmark(recorder, config, risk_rows)

    if "risk_loop" in selected and base_env is not None:
        print("[6/13] Signed risk-notice to PEP gate control loop")
        risk_control_loop_benchmark(base_env, recorder, config)

    if "exposure" in selected:
        print("[7/13] Exposure-window virtual-clock simulation")
        exposure_benchmark(recorder, config)

    if "network" in selected and base_env is not None:
        print("[8/13] Parameterized network model")
        network_benchmark(base_env, recorder, config)

    if "concurrency" in selected:
        print("[9/13] Shared-PEP RAC concurrency")
        concurrency_benchmark(recorder, config)

    if "full_auth_concurrency" in selected:
        print("[10/13] Full RBVP authentication concurrency")
        full_auth_concurrency_benchmark(recorder, config)

    if "dependency" in selected:
        print("[11/13] Registry-level RAC dependency scaling")
        dependency_scale_benchmark(recorder, config)

    if "revocation" in selected:
        print("[12/13] Signed soft revocation and two-holder hard revocation")
        if base_env is None:
            raise RuntimeError("revocation suite requires a base environment")
        soft_revocation_benchmark(base_env, recorder, config)
        hard_revocation_benchmark(recorder, config)

    if "attacks" in selected:
        print("[13/13] Baseline and ablation attack matrix")
        attack_benchmark(recorder, config, attack_rows)

    write_csv(
        os.path.join(output_dir, "raw_metrics.csv"),
        recorder.rows,
        RAW_FIELDS,
    )
    write_csv(
        os.path.join(output_dir, "attack_results.csv"),
        attack_rows,
        ATTACK_FIELDS,
    )
    write_csv(
        os.path.join(output_dir, "risk_timeline.csv"),
        risk_rows,
        RISK_FIELDS,
    )
    write_environment(output_dir, run_id, config)
    print(f"Raw experiment results written to: {output_dir}")


if __name__ == "__main__":
    main()
