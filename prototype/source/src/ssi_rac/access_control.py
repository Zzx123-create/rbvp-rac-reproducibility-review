"""PDP、PoP/Bearer RAC、持续风险状态和双层撤销联动。

本模块通过 SchemeConfig 同时实现主要基线和消融组。完整方案包含：

- 风险自适应 scope 与 TTL；
- 与临时 Ed25519 公钥绑定的 PoP-RAC；
- 有 stateSeq 的签名状态通知；
- 撤销注册表版本变化触发的保守型 RAC 重认证。

注册表级联动是标准 AnonCreds 能直接支持的粒度。它不会读取隐藏的
cred_rev_id，但同一注册表中任一撤销都可能使旧版本 RAC 一起重认证。
"""

from __future__ import annotations

import copy
import secrets
import threading
from collections import deque
from typing import Any, Dict, Iterable, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from .core import (
    AccessRequest,
    AuthResult,
    Decision,
    RAC,
    SoftRevocationNotice,
    canonical_json,
    load_public_key,
    now_s,
    random_nonce_hex,
    sha256_hex,
    sign_b64,
    verify_b64,
)
from .risk import RiskPolicy
from .variants import SchemeConfig, get_scheme


DEFAULT_REQUEST_CLOCK_SKEW_S = 30
# 与 AnonCredsSSIEnvironment.new_context 的默认 Verifier 标识保持一致。
# 生产部署应为每个 PEP 显式配置唯一 audience，而不是依赖默认值。
DEFAULT_PEP_AUDIENCE = "edge-verifier-a"
VALID_RAC_STATES = {
    "active",
    "restricted",
    "suspended",
    "expired",
    "reauth_required",
}


class PDP:
    """策略决策点：接收已验证 AuthResult 并签发/更新 RAC。"""

    def __init__(
        self,
        scheme: SchemeConfig | str = "adaptive_pop_dual",
        risk_policy: RiskPolicy | None = None,
    ) -> None:
        self.scheme = (
            get_scheme(scheme) if isinstance(scheme, str) else scheme
        )
        self.risk_policy = risk_policy or RiskPolicy()
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.current_policy_id = "policy-v1"

        # 可信 PDP 内部状态；不会公开进 RAC。
        self.active_racs: Dict[str, RAC] = {}
        self.rac_dependencies: Dict[str, Dict[str, int]] = {}
        self.state_sequences: Dict[str, int] = {}

    def decide(self, auth: AuthResult) -> Decision:
        """根据可信风险分数、策略版本和方案开关生成授权。"""

        if auth.context.policy_id != self.current_policy_id:
            return Decision(
                "reauth",
                {"resources": [], "actions": []},
                0,
                {},
                "policy_changed",
            )

        score = int(auth.context.risk_score_bp)
        level = self.risk_policy.level(score)

        # high/critical 不会因为 TTL_min 而获得一个短 RAC。
        if level == "critical":
            return Decision(
                "deny",
                {"resources": [], "actions": []},
                0,
                {},
                "critical_risk",
            )
        if level == "high":
            return Decision(
                "reauth",
                {"resources": [], "actions": []},
                0,
                {},
                "high_risk",
            )

        if self.scheme.adaptive_ttl:
            ttl_s = self.risk_policy.adaptive_ttl_s(score)
        else:
            ttl_s = self.scheme.fixed_ttl_s

        if level == "medium" and self.scheme.adaptive_scope:
            actions = (
                ["read"] if auth.context.action == "read" else []
            )
            return Decision(
                "shrink",
                {
                    "resources": [auth.context.resource_id],
                    "actions": actions,
                },
                ttl_s,
                {"max_rate_per_minute": 30},
                "medium_risk_restricted",
            )

        return Decision(
            "allow",
            {
                "resources": [auth.context.resource_id],
                "actions": [auth.context.action],
            },
            ttl_s,
            {"max_rate_per_minute": 120},
            "risk_accepted",
        )

    def issue_rac(
        self,
        auth: AuthResult,
        now: Optional[int] = None,
    ) -> Tuple[Decision, Optional[RAC]]:
        """在 allow/shrink 时签发 PDP 签名的短期令牌。"""

        if not self.scheme.uses_token:
            raise RuntimeError("selected scheme does not issue a token")

        decision = self.decide(auth)
        if decision.effect not in {"allow", "shrink"}:
            return decision, None

        issued_at = now_s() if now is None else int(now)
        rac_id = sha256_hex(
            {
                "pid": auth.pid,
                "rbvp": auth.rbvp_digest,
                "issued_at": issued_at,
                "random": secrets.token_hex(16),
                "scheme": self.scheme.name,
            }
        )

        body = {
            "rac_id": rac_id,
            "pid": auth.pid,
            # Bearer 方案故意不绑定 epk，用于对照令牌盗用风险。
            "ephemeral_public_key": (
                auth.ephemeral_public_key
                if self.scheme.pop_bound
                else ""
            ),
            "token_type": self.scheme.token_type,
            "audience": auth.context.verifier_id,
            "resources": decision.scope["resources"],
            "actions": decision.scope["actions"],
            "policy_id": auth.context.policy_id,
            "risk_score_bp": int(auth.context.risk_score_bp),
            "risk_level": self.risk_policy.level(
                auth.context.risk_score_bp
            ),
            "effect": decision.effect,
            "issued_at": issued_at,
            "expires_at": issued_at + decision.ttl_s,
            "rbvp_digest": auth.rbvp_digest,
            "registry_dependencies": dict(
                auth.registry_dependencies
            ),
            "state_seq": 0,
            "obligation": decision.obligation,
            "scheme": self.scheme.name,
        }
        signature = sign_b64(self.private_key, canonical_json(body))
        rac = RAC(body=body, signature=signature)

        self.active_racs[rac_id] = rac
        self.rac_dependencies[rac_id] = dict(
            auth.registry_dependencies
        )
        self.state_sequences[rac_id] = 0
        return decision, rac

    def _next_state_sequence(self, rac_id: str) -> int:
        next_value = self.state_sequences.get(rac_id, 0) + 1
        self.state_sequences[rac_id] = next_value
        return next_value

    def issue_state_notice(
        self,
        rac_id: str,
        status: str,
        reason: str,
        new_scope: Optional[Dict[str, list[str]]] = None,
        expires_at: Optional[int] = None,
        now: Optional[int] = None,
    ) -> SoftRevocationNotice:
        """签发带单调 stateSeq 的 RAC 状态通知。"""

        if status not in VALID_RAC_STATES:
            raise ValueError(f"unsupported RAC status: {status}")
        rac = self.active_racs.get(rac_id)
        if rac is None:
            raise ValueError("unknown rac_id")

        body = {
            "rac_id": rac_id,
            "status": status,
            "state_seq": self._next_state_sequence(rac_id),
            "new_scope": new_scope,
            "expires_at": expires_at,
            "reason": reason,
            "issued_at": now_s() if now is None else int(now),
            "notice_nonce": random_nonce_hex(16),
        }
        return SoftRevocationNotice(
            body=body,
            signature=sign_b64(
                self.private_key,
                canonical_json(body),
            ),
        )

    def issue_soft_revocation_notice(
        self,
        rac_id: str,
        status: str = "suspended",
        now: Optional[int] = None,
    ) -> SoftRevocationNotice:
        """兼容入口：签发人工软撤销通知。"""

        return self.issue_state_notice(
            rac_id,
            status=status,
            reason="manual_soft_revocation",
            now=now,
        )

    def issue_runtime_risk_notice(
        self,
        rac_id: str,
        risk_score_bp: int,
        now: Optional[int] = None,
    ) -> Optional[SoftRevocationNotice]:
        """根据新风险生成 restricted/suspended 状态更新。"""

        rac = self.active_racs.get(rac_id)
        if rac is None:
            raise ValueError("unknown rac_id")
        if not self.scheme.continuous_risk:
            return None

        level = self.risk_policy.level(risk_score_bp)
        if level == "low":
            return None
        if level == "medium":
            current_time = now_s() if now is None else int(now)
            shortened = current_time + self.risk_policy.adaptive_ttl_s(
                risk_score_bp
            )
            scope = {
                "resources": list(rac.body.get("resources", [])),
                "actions": [
                    action
                    for action in rac.body.get("actions", [])
                    if action == "read"
                ],
            }
            return self.issue_state_notice(
                rac_id,
                status="restricted",
                reason="runtime_risk_medium",
                new_scope=scope,
                expires_at=min(
                    int(rac.body["expires_at"]),
                    shortened,
                ),
                now=now,
            )
        return self.issue_state_notice(
            rac_id,
            status="suspended",
            reason=f"runtime_risk_{level}",
            now=now,
        )

    def cascade_registry_updates(
        self,
        current_registry_versions: Dict[str, int],
        now: Optional[int] = None,
    ) -> list[SoftRevocationNotice]:
        """对所有依赖过期注册表版本的活动 RAC 签发重认证通知。

        这是注册表级安全联动，而不是隐藏撤销索引的精确关联。
        """

        if not self.scheme.vc_rac_link:
            return []

        notices: list[SoftRevocationNotice] = []
        for rac_id, dependencies in list(
            self.rac_dependencies.items()
        ):
            stale = any(
                current_registry_versions.get(registry_id)
                != issued_version
                for registry_id, issued_version
                in dependencies.items()
            )
            if stale:
                notices.append(
                    self.issue_state_notice(
                        rac_id,
                        status="reauth_required",
                        reason="revocation_registry_version_changed",
                        now=now,
                    )
                )
        return notices

    def cleanup_expired(self, now: Optional[int] = None) -> int:
        """清理 PDP 过期依赖索引，返回删除数量。"""

        current = now_s() if now is None else int(now)
        expired = [
            rac_id
            for rac_id, rac in self.active_racs.items()
            if int(rac.body["expires_at"]) <= current
        ]
        for rac_id in expired:
            self.active_racs.pop(rac_id, None)
            self.rac_dependencies.pop(rac_id, None)
            self.state_sequences.pop(rac_id, None)
        return len(expired)


class DeviceSession:
    """设备获得令牌后维护的会话序号和临时私钥。"""

    def __init__(
        self,
        ephemeral_private_key: Optional[Ed25519PrivateKey],
        rac: RAC,
        scheme: SchemeConfig | str = "adaptive_pop_dual",
    ) -> None:
        self.ephemeral_private_key = ephemeral_private_key
        self.rac = rac
        self.scheme = (
            get_scheme(scheme) if isinstance(scheme, str) else scheme
        )
        self.sequence = 0

    def make_request(
        self,
        resource_id: str,
        action: str,
        body_hash: str = "",
        timestamp: Optional[int] = None,
        nonce: Optional[str] = None,
        sequence: Optional[int] = None,
        payload: Any = None,
    ) -> AccessRequest:
        """创建后续访问；PoP 方案签署全部安全相关字段。

        新代码应直接传 payload，由本函数计算 body_hash。保留 body_hash
        参数是为了兼容旧的网络适配层：若只传入预计算摘要，则 PEP 端
        必须通过 verify_and_enforce(actual_body=...) 提供真实正文，否则
        无法重新计算摘要并会安全拒绝。
        """

        if sequence is None:
            self.sequence += 1
            current_sequence = self.sequence
        else:
            current_sequence = int(sequence)

        # 未传正文和旧式摘要时使用很小的示例正文，保证历史实验调用
        # make_request(resource, action) 仍能运行，同时让 PEP 真正重算哈希。
        effective_payload = payload
        if effective_payload is None and not body_hash:
            effective_payload = {"payload": "sample"}

        computed_hash = (
            sha256_hex(effective_payload)
            if effective_payload is not None
            else body_hash
        )
        if body_hash and effective_payload is not None:
            if body_hash != computed_hash:
                raise ValueError(
                    "body_hash does not match the supplied payload"
                )

        request = {
            "rac_id": self.rac.body["rac_id"],
            "resource_id": resource_id,
            "action": action,
            "audience": self.rac.body.get("audience", ""),
            "seq": current_sequence,
            "timestamp": now_s() if timestamp is None else int(timestamp),
            "nonce": nonce or random_nonce_hex(16),
            "body_hash": computed_hash,
        }

        signature = ""
        if self.scheme.pop_bound:
            if self.ephemeral_private_key is None:
                # 攻击实验可构造无签名请求；PEP 会拒绝。
                signature = ""
            else:
                signature = sign_b64(
                    self.ephemeral_private_key,
                    canonical_json(request),
                )
        return AccessRequest(
            rac=self.rac,
            request=request,
            holder_signature=signature,
            payload=effective_payload,
        )


class PEP:
    """策略执行点：验证令牌、PoP、范围、状态和防重放字段。"""

    def __init__(
        self,
        pdp_public_key,
        scheme: SchemeConfig | str = "adaptive_pop_dual",
        risk_policy: RiskPolicy | None = None,
        local_audience: str = DEFAULT_PEP_AUDIENCE,
    ) -> None:
        self.pdp_public_key = pdp_public_key
        self.scheme = (
            get_scheme(scheme) if isinstance(scheme, str) else scheme
        )
        self.risk_policy = risk_policy or RiskPolicy()
        if not local_audience:
            raise ValueError("local_audience must not be empty")
        # audience 是 PEP 的本地身份，不从不可信请求中自动推断。
        self.local_audience = str(local_audience)

        self.rac_status: Dict[str, str] = {}
        self.rac_state_seq: Dict[str, int] = {}
        self.scope_overrides: Dict[str, Dict[str, list[str]]] = {}
        self.expiry_overrides: Dict[str, int] = {}
        self.last_sequence: Dict[str, int] = {}
        self.used_request_nonces: set[str] = set()
        self.used_notice_nonces: set[str] = set()
        # 每个 RAC 最近 60 秒内已成功提交的请求时间。deque 的读取、清理
        # 和追加都在 _lock 内完成，避免并发请求绕过 max_rate 义务。
        self.accepted_request_times: Dict[str, deque[int]] = {}
        self._lock = threading.Lock()

    def apply_state_notice(
        self,
        notice: SoftRevocationNotice,
    ) -> Tuple[bool, str]:
        """验签并按 stateSeq 原子应用 RAC 状态变化。"""

        body = notice.body
        if not verify_b64(
            self.pdp_public_key,
            notice.signature,
            canonical_json(body),
        ):
            return False, "invalid_state_notice_signature"

        rac_id = str(body.get("rac_id", ""))
        status = str(body.get("status", ""))
        notice_nonce = str(body.get("notice_nonce", ""))
        state_seq = int(body.get("state_seq", -1))
        if (
            not rac_id
            or status not in VALID_RAC_STATES
            or not notice_nonce
        ):
            return False, "invalid_state_notice_body"

        with self._lock:
            if notice_nonce in self.used_notice_nonces:
                return False, "state_notice_replay"
            if (
                self.scheme.enforce_state_sequence
                and state_seq
                <= self.rac_state_seq.get(rac_id, -1)
            ):
                return False, "stale_state_sequence"

            self.used_notice_nonces.add(notice_nonce)
            self.rac_status[rac_id] = status
            self.rac_state_seq[rac_id] = state_seq

            new_scope = body.get("new_scope")
            if isinstance(new_scope, dict):
                self.scope_overrides[rac_id] = {
                    "resources": list(
                        new_scope.get("resources", [])
                    ),
                    "actions": list(new_scope.get("actions", [])),
                }
            expires_at = body.get("expires_at")
            if expires_at is not None:
                self.expiry_overrides[rac_id] = int(expires_at)
        return True, "ok"

    def apply_soft_revocation_notice(
        self,
        notice: SoftRevocationNotice,
    ) -> Tuple[bool, str]:
        """旧函数名的兼容别名。"""

        ok, reason = self.apply_state_notice(notice)
        if reason == "invalid_state_notice_signature":
            return False, "invalid_soft_revocation_signature"
        return ok, reason

    def apply_notices(
        self,
        notices: Iterable[SoftRevocationNotice],
    ) -> tuple[int, list[str]]:
        applied = 0
        reasons: list[str] = []
        for notice in notices:
            ok, reason = self.apply_state_notice(notice)
            applied += int(ok)
            reasons.append(reason)
        return applied, reasons

    def verify_and_enforce(
        self,
        access_request: AccessRequest,
        current_registry_versions: Dict[str, int],
        observed_risk_score_bp: Optional[int] = None,
        now: Optional[int] = None,
        max_clock_skew_s: int = DEFAULT_REQUEST_CLOCK_SKEW_S,
        actual_body: Any = None,
    ) -> Tuple[str, str]:
        """验证一条令牌访问请求并返回执行结果。

        Ed25519 验签和正文摘要计算不修改共享状态，先在锁外完成。随后把
        RAC 状态、scope、expiry、撤销版本、防重放和限频的“检查+提交”
        放进同一临界区。由此，状态通知与访问请求并发时，请求只能看到
        通知生效前或生效后的完整状态，不能拿旧 scope 通过后再提交。

        actual_body 用于正文由 HTTP/MQTT 适配层单独承载的部署。若省略，
        则读取 access_request.payload；无论采用哪种方式，PEP 都会重算
        SHA-256，不能只相信设备提交的 body_hash。
        """

        rac = access_request.rac
        body = rac.body

        if not verify_b64(
            self.pdp_public_key,
            rac.signature,
            canonical_json(body),
        ):
            return "deny", "invalid_pdp_signature"

        rac_id = str(body.get("rac_id", ""))
        request = access_request.request
        if request.get("rac_id") != rac_id:
            return "deny", "rac_id_mismatch"

        # 不能仅比较 request.audience == RAC.audience，因为攻击者可把发给
        # 另一个边缘节点的完整合法令牌原样转发。本 PEP 还必须确认签名
        # RAC 的 audience 就是自己的本地身份。
        token_audience = str(body.get("audience", ""))
        if token_audience != self.local_audience:
            return "deny", "token_audience_mismatch"
        if request.get("audience") != token_audience:
            return "deny", "audience_mismatch"

        supplied_body = (
            actual_body
            if actual_body is not None
            else access_request.payload
        )
        if supplied_body is None:
            return "deny", "missing_actual_body"
        try:
            recomputed_body_hash = sha256_hex(supplied_body)
        except (TypeError, ValueError):
            return "deny", "invalid_request_payload"
        if not request.get("body_hash"):
            return "deny", "missing_body_hash"
        if request.get("body_hash") != recomputed_body_hash:
            return "deny", "body_hash_mismatch"

        if self.scheme.pop_bound:
            try:
                epk = load_public_key(
                    str(body.get("ephemeral_public_key", ""))
                )
            except Exception:
                return "deny", "invalid_ephemeral_key"
            if not verify_b64(
                epk,
                access_request.holder_signature,
                canonical_json(request),
            ):
                return "deny", "holder_pop_invalid"

        nonce = str(request.get("nonce", ""))
        if not nonce:
            return "deny", "missing_request_nonce"
        try:
            sequence = int(request.get("seq", 0))
            request_time = int(request.get("timestamp", 0))
        except (TypeError, ValueError):
            return "deny", "invalid_request_counter_or_timestamp"

        # 调用方应传入一次读取所得的注册表版本快照；复制可避免其在本
        # 函数检查过程中被同一进程的其他代码原地修改。
        versions_snapshot = dict(current_registry_versions)
        fixed_now = None if now is None else int(now)

        # 所有可变授权状态的检查和成功提交使用同一把锁。apply_state_notice
        # 也使用这把锁，因此 restricted/suspended/expiry 更新不会与请求
        # 提交交错成“按旧权限检查、按新状态提交”的竞态。
        with self._lock:
            current = now_s() if fixed_now is None else fixed_now

            if current < int(body.get("issued_at", 0)):
                return "deny", "not_yet_valid"
            token_expiry = int(body.get("expires_at", 0))
            effective_expiry = min(
                token_expiry,
                self.expiry_overrides.get(rac_id, token_expiry),
            )
            if current >= effective_expiry:
                return "reauth", "rac_expired"

            status = self.rac_status.get(rac_id, "active")
            if status in {"suspended", "expired"}:
                return "suspend", f"rac_{status}"
            if status == "reauth_required":
                return "reauth", "registry_update_requires_reauth"

            scope = self.scope_overrides.get(
                rac_id,
                {
                    "resources": list(body.get("resources", [])),
                    "actions": list(body.get("actions", [])),
                },
            )
            if request.get("resource_id") not in scope["resources"]:
                return "deny", "resource_out_of_scope"
            if request.get("action") not in scope["actions"]:
                return "deny", "action_out_of_scope"

            if abs(current - request_time) > max_clock_skew_s:
                return "deny", "request_timestamp_out_of_window"

            if self.scheme.vc_rac_link:
                dependencies = body.get("registry_dependencies", {})
                if any(
                    versions_snapshot.get(registry_id)
                    != issued_version
                    for registry_id, issued_version
                    in dependencies.items()
                ):
                    return (
                        "reauth",
                        "stale_revocation_registry_version",
                    )

            if (
                self.scheme.continuous_risk
                and observed_risk_score_bp is not None
            ):
                level = self.risk_policy.level(
                    observed_risk_score_bp
                )
                if level == "critical":
                    return "suspend", "runtime_risk_critical"
                if level == "high":
                    return "reauth", "runtime_risk_high"
                if level == "medium":
                    return "shrink", "runtime_risk_medium"

            if nonce in self.used_request_nonces:
                return "deny", "request_replay"
            if sequence <= self.last_sequence.get(rac_id, 0):
                return "deny", "sequence_replay"

            # 执行 PDP 写入 RAC 的频率义务。服务端接收时钟而非设备时间
            # 用于窗口统计，避免设备通过伪造 timestamp 绕过限频。
            obligation = body.get("obligation", {})
            raw_rate = (
                obligation.get("max_rate_per_minute")
                if isinstance(obligation, dict)
                else None
            )
            if raw_rate is not None:
                try:
                    max_rate = int(raw_rate)
                except (TypeError, ValueError):
                    return "deny", "invalid_rate_limit_obligation"
                if max_rate <= 0:
                    return "deny", "invalid_rate_limit_obligation"

                history = self.accepted_request_times.setdefault(
                    rac_id,
                    deque(),
                )
                cutoff = current - 60
                while history and history[0] <= cutoff:
                    history.popleft()
                if len(history) >= max_rate:
                    return "throttle", "rate_limit_exceeded"
            else:
                history = None

            # 只有前述全部检查成功后才一次性提交防重放和限频状态。
            self.used_request_nonces.add(nonce)
            self.last_sequence[rac_id] = sequence
            if history is not None:
                history.append(current)

            limited = (
                status == "restricted"
                or body.get("effect") == "shrink"
            )

        if limited:
            return "limited_permit", "ok"
        return "permit", "ok"


def tamper_rac(rac: RAC, field: str, value: Any) -> RAC:
    """复制 RAC 并篡改字段但保留原签名，用于攻击实验。"""

    body = copy.deepcopy(rac.body)
    body[field] = value
    return RAC(body=body, signature=rac.signature)
