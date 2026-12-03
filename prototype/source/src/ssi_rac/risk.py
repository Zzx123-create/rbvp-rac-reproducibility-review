"""整数化风险模型、滞回状态机、动态 TTL 与合成轨迹。

所有指标和风险分数都使用 0..10000 基点，避免把浮点数直接写入哈希、
签名或跨语言消息。该模型是可复现的专家规则仿真，不是工业攻击分类器。
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional


FEATURE_NAMES = (
    "vulnerability",
    "firmware_gap",
    "failure_rate",
    "request_frequency",
    "behavior_drift",
    "network_risk",
    "resource_sensitivity",
)

# 权重之和为 10000，使用整数乘法后再除以 10000。
DEFAULT_WEIGHTS_BP: Dict[str, int] = {
    "vulnerability": 1800,
    "firmware_gap": 1400,
    "failure_rate": 1500,
    "request_frequency": 1500,
    "behavior_drift": 1800,
    "network_risk": 1000,
    "resource_sensitivity": 1000,
}


def clamp_bp(value: int | float) -> int:
    return max(0, min(10000, int(round(value))))


@dataclass(frozen=True)
class RiskFeatures:
    """一个监测窗口内的七个 0..10000 指标。"""

    vulnerability: int = 0
    firmware_gap: int = 0
    failure_rate: int = 0
    request_frequency: int = 0
    behavior_drift: int = 0
    network_risk: int = 0
    resource_sensitivity: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            name: clamp_bp(getattr(self, name))
            for name in FEATURE_NAMES
        }


@dataclass(frozen=True)
class RiskPolicy:
    """风险阈值、平滑、滞回和 TTL 参数。"""

    eta: float = 0.6
    low_threshold_bp: int = 3000
    high_threshold_bp: int = 6000
    critical_threshold_bp: int = 8000
    recovery_threshold_bp: int = 2500
    medium_confirm_windows: int = 2
    recovery_confirm_windows: int = 3
    ttl_min_s: int = 5
    ttl_max_s: int = 60
    ttl_gamma: float = 2.0

    def __post_init__(self) -> None:
        if not 0 < self.eta <= 1:
            raise ValueError("eta must be in (0, 1]")
        if not (
            0
            < self.low_threshold_bp
            < self.high_threshold_bp
            < self.critical_threshold_bp
            <= 10000
        ):
            raise ValueError("risk thresholds must be strictly increasing")
        if self.ttl_min_s <= 0 or self.ttl_max_s < self.ttl_min_s:
            raise ValueError("invalid TTL bounds")
        if self.ttl_gamma <= 0:
            raise ValueError("ttl_gamma must be positive")

    def level(self, score_bp: int | float) -> str:
        score = clamp_bp(score_bp)
        if score < self.low_threshold_bp:
            return "low"
        if score < self.high_threshold_bp:
            return "medium"
        if score < self.critical_threshold_bp:
            return "high"
        return "critical"

    def adaptive_ttl_s(self, score_bp: int | float) -> int:
        """动态 TTL，随风险单调不增。"""

        ratio = clamp_bp(score_bp) / 10000.0
        span = self.ttl_max_s - self.ttl_min_s
        value = self.ttl_min_s + span * ((1.0 - ratio) ** self.ttl_gamma)
        return int(round(max(self.ttl_min_s, min(self.ttl_max_s, value))))

    def ttl(self, score: float, adaptive: bool = True) -> int:
        """兼容 0..1 浮点调用；协议内部仍使用 adaptive_ttl_s。"""

        if not adaptive:
            return self.ttl_max_s
        return self.adaptive_ttl_s(round(float(score) * 10000))


@dataclass(frozen=True)
class RiskObservation:
    window: int
    raw_score_bp: int
    smoothed_score_bp: int
    risk_level: str
    state: str
    transition: str
    critical_override: bool


@dataclass(frozen=True)
class RiskControlDecision:
    """风险状态机向 PDP 输出的、可签名通知决策。

    本对象本身不是权限通知，也没有密码学效力。可信 PDP 读取这些字段后，
    调用 ``issue_state_notice`` 生成带 Ed25519 签名和单调 ``stateSeq`` 的
    正式通知，PEP 验签后才会改变运行时访问状态。
    """

    observation: RiskObservation
    issue_notice: bool
    notice_status: Optional[str]
    reason: str
    new_scope: Optional[Dict[str, list[str]]]
    ttl_s: Optional[int]
    terminal: bool = False

    def pdp_notice_kwargs(
        self,
        rac_id: str,
        *,
        now: Optional[int] = None,
        original_expires_at: Optional[int] = None,
    ) -> Dict[str, object]:
        """转换成 ``PDP.issue_state_notice`` 可直接接收的参数。"""

        if not self.issue_notice or self.notice_status is None:
            raise ValueError("this risk decision does not require a notice")

        expires_at: Optional[int] = None
        if self.ttl_s is not None and now is not None:
            expires_at = int(now) + int(self.ttl_s)
            if original_expires_at is not None:
                expires_at = min(expires_at, int(original_expires_at))

        return {
            "rac_id": str(rac_id),
            "status": self.notice_status,
            "reason": self.reason,
            "new_scope": (
                None
                if self.new_scope is None
                else {
                    "resources": list(
                        self.new_scope.get("resources", [])
                    ),
                    "actions": list(self.new_scope.get("actions", [])),
                }
            ),
            "expires_at": expires_at,
            "now": now,
        }


class RiskStateMachine:
    """风险平滑与 Active/Restricted/Suspended/Denied 状态机。"""

    def __init__(
        self,
        policy: Optional[RiskPolicy] = None,
        weights: Optional[Dict[str, int]] = None,
    ) -> None:
        self.policy = policy or RiskPolicy()
        self.weights = dict(weights or DEFAULT_WEIGHTS_BP)
        if set(self.weights) != set(FEATURE_NAMES):
            raise ValueError("risk weights must cover all features")
        if sum(self.weights.values()) != 10000:
            raise ValueError("risk weights must sum to 10000")
        self.smoothed_score_bp = 0
        self.state = "active"
        self.window = -1
        self._medium_streak = 0
        self._recovery_streak = 0

    def raw_score(self, features: RiskFeatures) -> int:
        values = features.to_dict()
        weighted = sum(
            self.weights[name] * values[name]
            for name in FEATURE_NAMES
        )
        return clamp_bp(weighted / 10000.0)

    def update(
        self,
        features: RiskFeatures,
        *,
        critical_override: bool = False,
    ) -> RiskObservation:
        self.window += 1
        raw = self.raw_score(features)
        previous_state = self.state

        if critical_override:
            raw = 10000
            smoothed = 10000
        else:
            smoothed = clamp_bp(
                self.policy.eta * raw
                + (1.0 - self.policy.eta) * self.smoothed_score_bp
            )
        self.smoothed_score_bp = smoothed
        level = self.policy.level(smoothed)

        if critical_override or level == "critical":
            self.state = "denied"
            self._medium_streak = 0
            self._recovery_streak = 0
        elif level == "high":
            self.state = "suspended"
            self._medium_streak = 0
            self._recovery_streak = 0
        elif level == "medium":
            self._medium_streak += 1
            self._recovery_streak = 0
            if (
                self.state == "active"
                and self._medium_streak
                >= self.policy.medium_confirm_windows
            ):
                self.state = "restricted"
        else:
            self._medium_streak = 0
            if (
                self.state == "restricted"
                and smoothed < self.policy.recovery_threshold_bp
            ):
                self._recovery_streak += 1
                if (
                    self._recovery_streak
                    >= self.policy.recovery_confirm_windows
                ):
                    self.state = "active"
                    self._recovery_streak = 0
            else:
                self._recovery_streak = 0
            # suspended/denied 不因风险自然下降而恢复，必须重新认证。

        transition = (
            "none"
            if previous_state == self.state
            else f"{previous_state}->{self.state}"
        )
        return RiskObservation(
            window=self.window,
            raw_score_bp=raw,
            smoothed_score_bp=smoothed,
            risk_level=level,
            state=self.state,
            transition=transition,
            critical_override=critical_override,
        )


class RuntimeRiskController:
    """把监测指标变成 PDP 可签名的 RAC 状态通知决策。

    控制链条是：监测指标 -> 风险平滑/滞回 -> 控制决策 -> PDP 签名通知。
    ``restricted`` 在连续 medium 窗口后触发；只有连续低于恢复阈值的
    low 窗口才能恢复 ``active``。high 会挂起 RAC，critical 会把内部
    状态置为 denied，并向 PEP 发 suspended 通知。挂起或拒绝后不能靠
    风险自然下降自动恢复，必须重新执行 RBVP 认证。
    """

    def __init__(
        self,
        policy: Optional[RiskPolicy] = None,
        weights: Optional[Dict[str, int]] = None,
        full_scope: Optional[Dict[str, list[str]]] = None,
    ) -> None:
        self.machine = RiskStateMachine(policy=policy, weights=weights)
        self.policy = self.machine.policy
        self.full_scope = (
            {
                "resources": list(full_scope.get("resources", [])),
                "actions": list(full_scope.get("actions", [])),
            }
            if full_scope is not None
            else None
        )

    def _restricted_scope(self) -> Optional[Dict[str, list[str]]]:
        if self.full_scope is None:
            return None
        return {
            "resources": list(self.full_scope["resources"]),
            "actions": [
                action
                for action in self.full_scope["actions"]
                if action == "read"
            ],
        }

    def update(
        self,
        features: RiskFeatures,
        *,
        critical_override: bool = False,
    ) -> RiskControlDecision:
        """处理一个监测窗口，并仅在需要改变 PEP 状态时发出决策。"""

        observation = self.machine.update(
            features,
            critical_override=critical_override,
        )
        changed = observation.transition != "none"

        if observation.state == "restricted":
            return RiskControlDecision(
                observation=observation,
                issue_notice=changed,
                notice_status="restricted" if changed else None,
                reason="runtime_risk_medium_confirmed",
                new_scope=self._restricted_scope(),
                ttl_s=self.policy.adaptive_ttl_s(
                    observation.smoothed_score_bp
                ),
            )

        if observation.state == "suspended":
            return RiskControlDecision(
                observation=observation,
                issue_notice=changed,
                notice_status="suspended" if changed else None,
                reason="runtime_risk_high",
                new_scope=None,
                ttl_s=None,
            )

        if observation.state == "denied":
            # RAC 状态集合没有 denied；在 PEP 侧用 suspended 表示立即停止。
            return RiskControlDecision(
                observation=observation,
                issue_notice=changed,
                notice_status="suspended" if changed else None,
                reason="runtime_risk_critical",
                new_scope=None,
                ttl_s=None,
                terminal=True,
            )

        # 只有 restricted 经低风险滞回恢复时才发 active。初始 active 不发通知。
        recovered = observation.transition == "restricted->active"
        return RiskControlDecision(
            observation=observation,
            issue_notice=recovered,
            notice_status="active" if recovered else None,
            reason=(
                "runtime_risk_recovered_after_hysteresis"
                if recovered
                else "runtime_risk_no_state_change"
            ),
            new_scope=self.full_scope if recovered else None,
            ttl_s=None,
        )

    @staticmethod
    def issue_signed_notice(
        pdp,
        rac_id: str,
        decision: RiskControlDecision,
        *,
        now: Optional[int] = None,
        original_expires_at: Optional[int] = None,
    ):
        """用鸭子类型调用 PDP；无状态变化时返回 ``None``。"""

        if not decision.issue_notice:
            return None
        return pdp.issue_state_notice(
            **decision.pdp_notice_kwargs(
                rac_id,
                now=now,
                original_expires_at=original_expires_at,
            )
        )


def ttl_is_monotonic(
    policy: RiskPolicy,
    scores: Iterable[int],
) -> bool:
    """检查给定升序风险序列上的 TTL 是否单调不增。"""

    values = [policy.adaptive_ttl_s(score) for score in scores]
    return all(a >= b for a, b in zip(values, values[1:]))


def _frame(base: int = 500, **changes: int) -> RiskFeatures:
    values = {name: base for name in FEATURE_NAMES}
    values["resource_sensitivity"] = 2500
    values.update(changes)
    return RiskFeatures(**{key: clamp_bp(value) for key, value in values.items()})


def _noisy(frame: RiskFeatures, rng: random.Random, sigma: int = 150) -> RiskFeatures:
    return RiskFeatures(
        **{
            name: clamp_bp(value + rng.gauss(0, sigma))
            for name, value in frame.to_dict().items()
        }
    )


def scenario_frames(
    name: str,
    windows: int,
    seed: int,
) -> list[tuple[RiskFeatures, bool]]:
    """生成指定长度的合成轨迹及 critical 覆盖标志。"""

    if windows <= 0:
        raise ValueError("windows must be positive")
    allowed = {
        "normal",
        "request_burst",
        "brute_force",
        "firmware_degradation",
        "gradual_drift",
        "critical_violation",
        "attack_recovery",
        "notification_partition",
    }
    if name not in allowed:
        raise ValueError(f"unknown risk scenario: {name}")

    rng = random.Random(seed)
    rows: list[tuple[RiskFeatures, bool]] = []
    attack_start = max(1, windows // 6)
    attack_end = max(attack_start + 1, windows // 2)

    for index in range(windows):
        critical = False
        frame = _frame()
        inside = attack_start <= index < attack_end

        if name == "request_burst" and inside:
            frame = _frame(
                request_frequency=8500,
                failure_rate=3500,
                behavior_drift=3000,
            )
        elif name in {"brute_force", "notification_partition"} and inside:
            frame = _frame(
                failure_rate=9000,
                request_frequency=9500,
                behavior_drift=7500,
                network_risk=6500,
            )
        elif name == "firmware_degradation":
            progress = index / max(1, windows - 1)
            frame = _frame(
                firmware_gap=int(500 + 9000 * progress),
                vulnerability=int(500 + 8000 * progress),
            )
        elif name == "gradual_drift":
            progress = index / max(1, windows - 1)
            frame = _frame(
                behavior_drift=int(500 + 9500 * progress),
                request_frequency=int(500 + 4500 * progress),
            )
        elif name == "critical_violation" and index == attack_start:
            frame = _frame(
                resource_sensitivity=10000,
                behavior_drift=10000,
            )
            critical = True
        elif name == "attack_recovery" and inside:
            frame = _frame(
                failure_rate=8500,
                request_frequency=9000,
                behavior_drift=7000,
                network_risk=6000,
            )

        rows.append((_noisy(frame, rng), critical))
    return rows


def run_scenario(
    name: str,
    windows: int,
    seed: int,
    policy: Optional[RiskPolicy] = None,
) -> List[RiskObservation]:
    """运行一条合成轨迹并返回逐窗口状态。"""

    machine = RiskStateMachine(policy)
    return [
        machine.update(frame, critical_override=critical)
        for frame, critical in scenario_frames(name, windows, seed)
    ]


# 兼容早期对外名称。
RiskEngine = RiskStateMachine
