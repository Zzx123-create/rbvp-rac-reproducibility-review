"""论文增强实验：冷启动/存储、完整认证并发与真实风险控制闭环。

本模块只补充原 ``experiments.py`` 没有覆盖的测量维度。它刻意区分：

* ``lifecycle`` 和 ``full_auth_concurrency``：真实执行 AnonCreds/CL、
  CL_ACCUM 与 Ed25519；
* ``risk_control_loop``：默认可使用 ToN_IoT 实验室流量的受控轨迹注入，
  状态通知签名、PEP 验签、状态落地以及下一条访问门控均走真实代码路径。

ToN_IoT train/test 网络子集不含原始时间戳，因此论文中应称为“真实流量
特征驱动的逻辑窗口注入”，不能写成真实工厂在线检测准确率。
"""

from __future__ import annotations

import concurrent.futures
import json
import math
import os
import random
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Dict, Iterable, Protocol

import psutil

from .access_control import DeviceSession, PDP, PEP
from .anoncreds_system import AnonCredsSSIEnvironment, VC_TYPES
from .risk import RiskPolicy, RuntimeRiskController, scenario_frames
from .trace_risk import (
    TonIoTTraceSource,
    trace_weights_from_config,
)
from .variants import get_scheme


class Recorder(Protocol):
    """避免与主实验模块循环导入所需的最小记录器接口。"""

    def add(
        self,
        suite: str,
        scheme: str,
        metric: str,
        value: float,
        unit: str,
        repetition: int,
        **kwargs: Any,
    ) -> None: ...


class PeakRSSMonitor:
    """后台采样当前进程 RSS，覆盖 Rust 原生库分配的内存。

    ``tracemalloc`` 只能看到 Python 分配，无法完整覆盖 AnonCreds 的 Rust
    内存；因此这里用 psutil 读取进程 RSS。1 ms 采样仍可能漏掉更短的尖峰，
    论文中应称为“采样峰值 RSS”，不要称为理论最大内存。
    """

    def __init__(self, interval_s: float = 0.001) -> None:
        self.interval_s = interval_s
        self.process = psutil.Process(os.getpid())
        self.start_rss = 0
        self.peak_rss = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "PeakRSSMonitor":
        self.start_rss = self.process.memory_info().rss
        self.peak_rss = self.start_rss

        def sample() -> None:
            while not self._stop.is_set():
                self.peak_rss = max(
                    self.peak_rss,
                    self.process.memory_info().rss,
                )
                self._stop.wait(self.interval_s)

        self._thread = threading.Thread(target=sample, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.peak_rss = max(
            self.peak_rss,
            self.process.memory_info().rss,
        )
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)

    @property
    def delta_bytes(self) -> int:
        return max(0, self.peak_rss - self.start_rss)


def _json_size(value: object) -> int:
    method = getattr(value, "to_json", None)
    if callable(method):
        return len(str(method()).encode("utf-8"))
    return 0


def _file_size(path: str) -> int:
    candidate = Path(path)
    if candidate.is_file():
        return candidate.stat().st_size
    if candidate.is_dir():
        return sum(
            item.stat().st_size
            for item in candidate.rglob("*")
            if item.is_file()
        )
    return 0


def _environment_storage(env: AnonCredsSSIEnvironment) -> Dict[str, int]:
    """把设备私有状态和公共撤销材料分开统计。"""

    holder_bytes = 0
    for device in env.devices:
        holder_bytes += len(str(device.link_secret).encode("utf-8"))
        holder_bytes += sum(
            _json_size(credential)
            for credential in device.credentials.values()
        )
        holder_bytes += sum(
            _json_size(state)
            for state in device.revocation_states.values()
        )

    public_bytes = 0
    tails_bytes = 0
    for artifact in env.artifacts.values():
        public_bytes += sum(
            _json_size(item)
            for item in (
                artifact.schema,
                artifact.cred_def,
                artifact.rev_reg_def,
                artifact.status_list,
            )
        )
        tails_bytes += _file_size(artifact.tails_path)

    return {
        "holder_private_state_bytes": holder_bytes,
        "public_metadata_bytes": public_bytes,
        "tails_bytes": tails_bytes,
        "working_directory_bytes": _file_size(env.work_dir),
    }


def lifecycle_benchmark(
    recorder: Recorder,
    config: Dict[str, Any],
) -> None:
    """在独立子进程中拆分测量基础设施初始化、签发与存储。

    每个样本使用全新Python进程，且任务顺序由固定随机种子打乱。这样既
    保证结果可复现，也避免把Holder规模固定按升序运行所产生的缓存、温度
    和原生内存分配器偏差误认为规模效应。
    """

    attrs = int(config["attributes_per_vc"][0])
    capacity = int(config["revocation_capacity"])
    holder_counts = [
        int(value)
        for value in config.get("lifecycle_holder_counts", [1, 2, 5])
    ]
    warmup = int(config.get("lifecycle_warmup", 1))
    repetitions = int(config.get("lifecycle_repetitions", 5))

    tasks: list[tuple[int, bool, int]] = []
    for holder_count in holder_counts:
        if holder_count >= capacity:
            raise ValueError(
                "lifecycle holder count must be smaller than capacity; "
                "AnonCreds reserves revocation index 0"
            )
        for warm_index in range(warmup):
            tasks.append((holder_count, False, warm_index))
        for repetition in range(repetitions):
            tasks.append((holder_count, True, repetition))

    random.Random(int(config["seed"]) + 10_001).shuffle(tasks)
    for holder_count, record, repetition in tasks:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "ssi_rac.lifecycle_child",
                "--attributes",
                str(attrs),
                "--capacity",
                str(capacity),
                "--holders",
                str(holder_count),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        lines = [line for line in completed.stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError("lifecycle child returned no JSON result")
        result = json.loads(lines[-1])
        if not record:
            continue

        common = {
            "suite": "lifecycle_real_crypto",
            "scheme": "adaptive_pop_dual",
            "repetition": repetition,
            "attrs_per_vc": attrs,
            "scenario": f"holders_{holder_count}",
            "holder_count": holder_count,
            "revocation_capacity": capacity,
        }
        for metric, value in result.items():
            if metric == "holder_count":
                continue
            unit = "ms" if metric.endswith("_ms") else "bytes"
            recorder.add(
                metric=metric,
                value=float(value),
                unit=unit,
                **common,
            )


def _one_full_auth(
    env: AnonCredsSSIEnvironment,
) -> float:
    start = time.perf_counter_ns()
    context = env.new_context()
    session = env.generate_rbvp(context, bind_proof_context=True)
    try:
        ok, auth, reason = env.verify_rbvp(
            session.rbvp,
            context,
            bind_proof_context=True,
        )
        if not ok or auth is None:
            raise RuntimeError(f"full authentication failed: {reason}")
    finally:
        env.release_rbvp(session.rbvp)
    return (time.perf_counter_ns() - start) / 1_000_000.0


def full_auth_concurrency_benchmark(
    recorder: Recorder,
    config: Dict[str, Any],
) -> None:
    """测量“生成+验证完整RBVP”的并发，而非仅测RAC在线门控。"""

    levels = [
        int(value)
        for value in config.get("full_auth_concurrency_levels", [1, 2, 4])
    ]
    per_worker = int(config.get("full_auth_requests_per_worker", 2))
    warmup = int(config.get("full_auth_concurrency_warmup", 1))
    repetitions = int(config.get("full_auth_concurrency_repetitions", 3))
    attrs = int(config["attributes_per_vc"][0])
    capacity = int(config["revocation_capacity"])

    # 每个并发Holder使用独立环境，避免把共享Rust句柄的线程安全假设混入结果。
    with ExitStack() as stack:
        environments: list[AnonCredsSSIEnvironment] = []
        for _ in range(max(levels)):
            work = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="ssi_rac_auth_conc_")
            )
            environments.append(
                AnonCredsSSIEnvironment(
                    attrs,
                    capacity,
                    holder_count=1,
                    work_dir=work,
                )
            )

        for level in levels:
            for round_index in range(warmup + repetitions):
                record = round_index >= warmup
                repetition = round_index - warmup
                latencies: list[float] = []
                lock = threading.Lock()

                def worker(env: AnonCredsSSIEnvironment) -> None:
                    local = [_one_full_auth(env) for _ in range(per_worker)]
                    with lock:
                        latencies.extend(local)

                with PeakRSSMonitor() as memory:
                    start = time.perf_counter_ns()
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=level
                    ) as pool:
                        futures = [
                            pool.submit(worker, environments[index])
                            for index in range(level)
                        ]
                        for future in futures:
                            future.result()
                    elapsed_s = max(
                        (time.perf_counter_ns() - start) / 1_000_000_000.0,
                        1e-9,
                    )

                if not record:
                    continue

                ordered = sorted(latencies)
                p95_index = min(
                    len(ordered) - 1,
                    math.ceil(0.95 * len(ordered)) - 1,
                )
                common = {
                    "suite": "full_auth_concurrency_real_crypto",
                    "scheme": "adaptive_pop_dual",
                    "repetition": repetition,
                    "attrs_per_vc": attrs,
                    "concurrency": level,
                }
                for metric, value, unit in (
                    (
                        "full_auth_throughput_per_s",
                        len(latencies) / elapsed_s,
                        "authentications/s",
                    ),
                    (
                        "full_auth_mean_latency_ms",
                        statistics.fmean(latencies),
                        "ms",
                    ),
                    (
                        "full_auth_p95_latency_ms",
                        ordered[p95_index],
                        "ms",
                    ),
                    (
                        "full_auth_peak_rss_delta_bytes",
                        memory.delta_bytes,
                        "bytes",
                    ),
                ):
                    recorder.add(
                        metric=metric,
                        value=value,
                        unit=unit,
                        **common,
                    )


def risk_control_loop_benchmark(
    env: AnonCredsSSIEnvironment,
    recorder: Recorder,
    config: Dict[str, Any],
) -> None:
    """把风险输入接入PDP签名通知、PEP验签和下一请求门控。

    每次重复使用新RAC，避免一次 ``suspended`` 后不可恢复的会话污染下一次
    样本。状态机仍负责平滑与滞回；只有发生状态转换时才签发通知。
    """

    scheme = get_scheme("adaptive_pop_dual")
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
    scenarios = (
        config.get(
            "closed_loop_attack_types",
            config.get(
                "risk_attack_types",
                ["ddos", "dos", "password", "scanning", "injection", "mitm"],
            ),
        )
        if trace_source is not None
        else config.get(
            "closed_loop_scenarios",
            ["attack_recovery", "brute_force", "critical_violation"],
        )
    )
    windows = int(config.get("closed_loop_windows", 30))
    repetitions = int(config.get("closed_loop_repetitions", 5))
    risk_monitor_interval_s = int(
        config.get("risk_monitor_interval_s", 1)
    )
    if risk_monitor_interval_s <= 0:
        raise ValueError("risk_monitor_interval_s must be positive")
    base_seed = int(config["seed"]) + 80_000

    for scenario in scenarios:
        for repetition in range(repetitions):
            context = env.new_context(risk_score_bp=1000, risk_level="low")
            session = env.generate_rbvp(context, bind_proof_context=True)
            try:
                ok, auth, reason = env.verify_rbvp(
                    session.rbvp,
                    context,
                    bind_proof_context=True,
                )
                if not ok or auth is None:
                    raise RuntimeError(reason)
                pdp = PDP(scheme, policy)
                _, rac = pdp.issue_rac(auth)
                if rac is None:
                    raise RuntimeError("RAC issuance failed")
                pep = PEP(pdp.public_key, scheme)
                device = DeviceSession(
                    session.ephemeral_private_key,
                    rac,
                    scheme,
                )
                controller = RuntimeRiskController(
                    policy,
                    weights=trace_weights,
                    full_scope={
                        "resources": list(rac.body["resources"]),
                        "actions": list(rac.body["actions"]),
                    },
                )
                notice_count = 0
                transition_count = 0
                terminal_attempts = 0
                terminal_block_successes = 0
                notice_path_ms: list[float] = []
                logical_start = int(rac.body["issued_at"])
                attack_onset_window: int | None = None
                first_attack_notice_window: int | None = None
                attack_phase_requests = 0
                attack_phase_permits = 0
                attack_phase_controlled = 0
                pre_attack_requests = 0
                pre_attack_blocks = 0
                recovery_requests = 0
                recovery_blocks = 0

                if trace_source is not None:
                    trace_frames = trace_source.scenario_frames(
                        str(scenario),
                        windows=windows,
                        seed=base_seed + repetition,
                    )
                    frame_inputs = [
                        (frame.features, False, frame)
                        for frame in trace_frames
                    ]
                else:
                    frame_inputs = [
                        (features, critical, None)
                        for features, critical in scenario_frames(
                            str(scenario),
                            windows=windows,
                            seed=base_seed + repetition,
                        )
                    ]

                for window_index, (features, critical, trace_frame) in enumerate(
                    frame_inputs,
                    start=1,
                ):
                    if (
                        trace_frame is not None
                        and trace_frame.ground_truth_attack
                        and attack_onset_window is None
                    ):
                        attack_onset_window = window_index
                    logical_now = (
                        logical_start
                        + window_index * risk_monitor_interval_s
                    )
                    decision = controller.update(
                        features,
                        critical_override=critical,
                    )
                    observation = decision.observation
                    if observation.transition != "none":
                        transition_count += 1

                    notice_start_ns: int | None = None
                    if decision.issue_notice:
                        if (
                            trace_frame is not None
                            and trace_frame.ground_truth_attack
                            and first_attack_notice_window is None
                        ):
                            first_attack_notice_window = window_index
                        notice_start_ns = time.perf_counter_ns()
                        notice = pdp.issue_state_notice(
                            **decision.pdp_notice_kwargs(
                                str(rac.body["rac_id"]),
                                now=logical_now,
                                original_expires_at=int(
                                    rac.body["expires_at"]
                                ),
                            )
                        )
                        notice_count += 1
                        applied, apply_reason = pep.apply_state_notice(
                            notice
                        )
                        if not applied:
                            raise RuntimeError(apply_reason)

                    request = device.make_request(
                        context.resource_id,
                        context.action,
                        timestamp=logical_now,
                    )
                    effect, _ = pep.verify_and_enforce(
                        request,
                        env.registry_versions,
                        now=logical_now,
                    )
                    if trace_frame is not None:
                        permitted = effect in {"permit", "limited_permit"}
                        if trace_frame.ground_truth_attack:
                            attack_phase_requests += 1
                            attack_phase_permits += int(permitted)
                            attack_phase_controlled += int(
                                observation.state
                                in {"restricted", "suspended", "denied"}
                            )
                        elif trace_frame.phase == "pre_attack":
                            pre_attack_requests += 1
                            pre_attack_blocks += int(not permitted)
                        else:
                            recovery_requests += 1
                            recovery_blocks += int(not permitted)
                    if notice_start_ns is not None:
                        notice_path_ms.append(
                            (
                                time.perf_counter_ns()
                                - notice_start_ns
                            )
                            / 1_000_000.0
                        )

                    if observation.state in {"suspended", "denied"}:
                        terminal_attempts += 1
                        blocked = effect in {
                            "suspend",
                            "reauth",
                            "deny",
                        }
                        terminal_block_successes += int(blocked)
                        if not blocked:
                            raise RuntimeError(
                                "terminal risk state did not remain blocked: "
                                f"state={observation.state}; effect={effect}"
                            )

                terminal_block_rate = (
                    terminal_block_successes / terminal_attempts
                    if terminal_attempts
                    else 0.0
                )
                response_observed = int(first_attack_notice_window is not None)
                response_latency_windows = (
                    first_attack_notice_window - attack_onset_window
                    if (
                        first_attack_notice_window is not None
                        and attack_onset_window is not None
                    )
                    else windows
                )
                attack_phase_permit_rate = (
                    attack_phase_permits / attack_phase_requests
                    if attack_phase_requests
                    else 0.0
                )
                attack_phase_control_rate = (
                    attack_phase_controlled / attack_phase_requests
                    if attack_phase_requests
                    else 0.0
                )
                pre_attack_block_rate = (
                    pre_attack_blocks / pre_attack_requests
                    if pre_attack_requests
                    else 0.0
                )
                recovery_block_rate = (
                    recovery_blocks / recovery_requests
                    if recovery_requests
                    else 0.0
                )

                common = {
                    "suite": "risk_control_loop_real_path",
                    "scheme": scheme.name,
                    "scenario": (
                        f"ton_iot_{scenario}"
                        if trace_source is not None
                        else str(scenario)
                    ),
                    "repetition": repetition,
                    "attrs_per_vc": env.attributes_per_vc,
                    "seed": base_seed + repetition,
                }
                for metric, value, unit in (
                    ("state_transitions", transition_count, "count"),
                    ("signed_notices", notice_count, "count"),
                    (
                        "terminal_attempts",
                        terminal_attempts,
                        "count",
                    ),
                    (
                        "terminal_block_successes",
                        terminal_block_successes,
                        "count",
                    ),
                    (
                        "terminal_block_rate",
                        terminal_block_rate,
                        "ratio",
                    ),
                    (
                        "signed_notice_to_next_gate_mean_ms",
                        statistics.fmean(notice_path_ms)
                        if notice_path_ms
                        else 0.0,
                        "ms",
                    ),
                    (
                        "attack_response_observed",
                        response_observed,
                        "ratio",
                    ),
                    (
                        "attack_response_latency_windows",
                        response_latency_windows,
                        "window",
                    ),
                    (
                        "attack_response_latency_s",
                        response_latency_windows * risk_monitor_interval_s,
                        "s",
                    ),
                    (
                        "attack_phase_access_permit_rate",
                        attack_phase_permit_rate,
                        "ratio",
                    ),
                    (
                        "attack_phase_controlled_state_rate",
                        attack_phase_control_rate,
                        "ratio",
                    ),
                    (
                        "pre_attack_access_block_rate",
                        pre_attack_block_rate,
                        "ratio",
                    ),
                    (
                        "recovery_access_block_rate",
                        recovery_block_rate,
                        "ratio",
                    ),
                ):
                    recorder.add(
                        metric=metric,
                        value=value,
                        unit=unit,
                        **common,
                    )
            finally:
                env.release_rbvp(session.rbvp)
