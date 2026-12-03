"""项目公共工具和协议数据结构。

本文件只做三件事：

1. 提供确定性 JSON、SHA-256、Base64 和 Ed25519 工具；
2. 定义 RBVP、RAC、访问请求、状态通知等数据对象；
3. 把上下文转成 AnonCreds v1 接受的 80-bit 十进制 nonce。

特别说明：AnonCreds v1 的 proof-request nonce 接口是 80 bit。本文仍以
SHA-256 计算转录摘要，但最终挑战强度受该接口限制，不能把它描述为完整
128-bit 的 AnonCreds 挑战。
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json(value: Any) -> bytes:
    """把对象编码为确定性 UTF-8 JSON 字节。

    签名方和验证方必须得到完全相同的字节。键排序、紧凑分隔符和固定
    UTF-8 编码用于避免普通 JSON 中键顺序或空格差异导致验签失败。
    """

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_bytes(value: Any) -> bytes:
    """计算 SHA-256，并返回 32 字节摘要。"""

    data = value if isinstance(value, bytes) else canonical_json(value)
    return hashlib.sha256(data).digest()


def sha256_hex(value: Any) -> str:
    """计算 SHA-256，并返回 64 个十六进制字符。"""

    return sha256_bytes(value).hex()


def b64e(data: bytes) -> str:
    """把二进制编码为无填充 URL-safe Base64。"""

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    """还原无填充 URL-safe Base64。"""

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_key_b64(key: Ed25519PublicKey) -> str:
    """把 Ed25519 公钥编码为 Base64，便于写入 RBVP/RAC。"""

    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64e(raw)


def load_public_key(text: str) -> Ed25519PublicKey:
    """从 Base64 恢复 Ed25519 公钥。"""

    return Ed25519PublicKey.from_public_bytes(b64d(text))


def sign_b64(key: Ed25519PrivateKey, message: bytes) -> str:
    """使用 Ed25519 签名，并返回 Base64 签名。"""

    return b64e(key.sign(message))


def verify_b64(
    key: Ed25519PublicKey,
    signature: str,
    message: bytes,
) -> bool:
    """验证 Ed25519 签名；格式错误或签名错误都返回 False。"""

    try:
        key.verify(b64d(signature), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def now_s() -> int:
    """当前 Unix 秒。正式部署应使用可信时钟同步。"""

    return int(time.time())


def random_nonce_hex(nbytes: int = 16) -> str:
    """生成一次性随机挑战；默认 128 bit。"""

    return secrets.token_hex(nbytes)


def random_session_pid() -> str:
    """生成每次完整认证都变化的 256-bit 会话标识。

    pid 不是 link secret 的可验证假名，也不证明设备身份；它只用于当前
    RBVP/RAC 会话索引，降低固定标识带来的直接关联。
    """

    return b64e(secrets.token_bytes(32))


# 兼容早期内部命名；公开文档统一使用 random_session_pid。
random_pid = random_session_pid


def anoncreds_nonce(*parts: Any) -> str:
    """把规范化协议转录映射为合法的 AnonCreds 80-bit 十进制 nonce。

    调用方必须把 Verifier 产生的新鲜基础挑战放入 parts。此函数做域分离、
    长度无歧义的 JSON 编码和 SHA-256，再取前 80 bit。因为输出空间是
    80 bit，所以不能声称该 proof-request nonce 本身具有 128-bit 强度。
    """

    transcript = {
        "domain_separator": "SSI-RAC-ANONCREDS-NONCE-v2",
        "parts": list(parts),
    }
    digest = sha256_bytes(transcript)
    value = int.from_bytes(digest[:10], "big")
    return str(max(1, value))


@dataclass(frozen=True)
class AccessContext:
    """Verifier 为一次完整 RBVP 认证确定的访问上下文。

    risk_basis_points 使用 0..10000 的整数，避免浮点数在跨语言序列化时
    产生不同字节。论文中的风险值 R 等于 risk_basis_points / 10000。
    """

    resource_id: str
    action: str
    policy_id: str
    risk_score_bp: int
    risk_level: str
    epoch: int
    nonce: str
    domain: str = "factory-a"
    verifier_id: str = "edge-verifier-a"

    @property
    def risk_score(self) -> float:
        """返回便于计算和绘图的 0..1 风险值。"""

        return self.risk_score_bp / 10000.0

    @property
    def risk_basis_points(self) -> int:
        """更易读的只读别名。"""

        return self.risk_score_bp

    def to_dict(self) -> Dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "action": self.action,
            "policy_id": self.policy_id,
            "risk_score_bp": self.risk_score_bp,
            "risk_level": self.risk_level,
            "epoch": self.epoch,
            "nonce": self.nonce,
            "domain": self.domain,
            "verifier_id": self.verifier_id,
        }


@dataclass
class RBVP:
    """风险绑定式 AnonCreds 呈现及会话临时密钥持有证明。"""

    pid: str
    ephemeral_public_key: str
    context: AccessContext
    revocation_timestamp: int
    registry_versions: Dict[str, int]
    presentation: Any
    holder_signature: str

    def presentation_json(self) -> str:
        return self.presentation.to_json()

    def unsigned_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "ephemeral_public_key": self.ephemeral_public_key,
            "context": self.context.to_dict(),
            "revocation_timestamp": self.revocation_timestamp,
            "registry_versions": self.registry_versions,
            "presentation": json.loads(self.presentation_json()),
        }

    def to_wire_dict(self) -> Dict[str, Any]:
        value = self.unsigned_dict()
        value["holder_signature"] = self.holder_signature
        return value

    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_wire_dict())

    def digest(self) -> str:
        return sha256_hex(self.to_wire_dict())

    @property
    def revocation_versions(self) -> Dict[str, int]:
        """兼容旧代码的只读别名。"""

        return self.registry_versions


@dataclass(frozen=True)
class AuthResult:
    """Verifier 验证成功后交给 PDP 的内部结果。

    revocation_dependencies 是“撤销注册表版本”依赖，不是隐藏的单凭证
    cred_rev_id。标准 AnonCreds 呈现不会向 Verifier 泄露撤销索引。
    """

    pid: str
    ephemeral_public_key: str
    disclosed: Dict[str, str]
    context: AccessContext
    rbvp_digest: str
    registry_dependencies: Dict[str, int]

    @property
    def revocation_versions(self) -> Dict[str, int]:
        """兼容旧代码的只读别名。"""

        return self.registry_dependencies

    @property
    def revocation_dependencies(self) -> Dict[str, int]:
        """语义更完整的只读别名。"""

        return self.registry_dependencies


@dataclass
class RAC:
    """PDP 签发的短期运行时访问凭证。"""

    body: Dict[str, Any]
    signature: str

    def to_wire_dict(self) -> Dict[str, Any]:
        return {"body": self.body, "signature": self.signature}

    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_wire_dict())


@dataclass
class AccessRequest:
    """设备后续访问请求。

    PoP 方案中 holder_signature 为 Ed25519 签名；Bearer 消融组中为空串。
    payload 是本次业务请求的真实正文（JSON 可序列化对象）。设备
    只在签名字段中放入其 SHA-256 摘要，PEP 收到请求后必须根据这里的
    payload（或网络适配层单独传入的 actual_body）重新计算摘要。这样正文
    被代理、网关或攻击者替换时，即使其没有修改已签名字段也会被发现。
    原始 bytes 正文应由传输适配层承载，并通过 actual_body 交给 PEP。
    """

    rac: RAC
    request: Dict[str, Any]
    holder_signature: str = ""
    payload: Any = None

    def to_wire_dict(self) -> Dict[str, Any]:
        return {
            "rac": self.rac.to_wire_dict(),
            "request": self.request,
            "holder_signature": self.holder_signature,
            "payload": self.payload,
        }

    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_wire_dict())


@dataclass(frozen=True)
class SoftRevocationNotice:
    """PDP 发给 PEP 的签名状态更新通知。"""

    body: Dict[str, Any]
    signature: str

    def to_wire_dict(self) -> Dict[str, Any]:
        return {"body": self.body, "signature": self.signature}

    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_wire_dict())


@dataclass(frozen=True)
class Decision:
    """风险自适应授权结果。"""

    effect: str
    scope: Dict[str, list[str]]
    ttl_s: int
    obligation: Dict[str, Any]
    reason: str


@dataclass(frozen=True)
class TimerResult:
    """函数返回值和高精度耗时。"""

    value: Any
    elapsed_ms: float


def timed(callable_obj, *args, **kwargs) -> TimerResult:
    """使用 perf_counter_ns 测量一次调用的墙钟耗时。"""

    start = time.perf_counter_ns()
    value = callable_obj(*args, **kwargs)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000.0
    return TimerResult(value=value, elapsed_ms=elapsed_ms)


def versions_stale(
    recorded: Mapping[str, int],
    current: Mapping[str, int],
) -> bool:
    """任一记录过的撤销注册表版本变化即返回 True。

    这是隐私友好的注册表级联动：它不会恢复单凭证撤销索引，但可能使
    同一注册表中的其他活动 RAC 一并重新认证。论文必须报告该取舍。
    """

    return any(current.get(key) != value for key, value in recorded.items())


class ChallengeStore:
    """Verifier 一次性挑战的线程安全状态机。

    状态为 issued、consumed、expired 或 unknown。consume 在同一把锁下
    检查并修改状态，因此两个并发请求不可能同时消费同一个挑战。
    """

    def __init__(self, ttl_s: int = 120) -> None:
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        self.ttl_s = ttl_s
        self._issued_at: Dict[str, float] = {}
        self._consumed_at: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._issue_count = 0

    def issue(self) -> str:
        challenge = random_nonce_hex(16)
        with self._lock:
            self._issue_count += 1
            if self._issue_count % 1000 == 0:
                self._prune_locked()
            self._issued_at[challenge] = time.monotonic()
        return challenge

    def status(self, challenge: str) -> str:
        with self._lock:
            if challenge in self._consumed_at:
                return "consumed"
            issued_at = self._issued_at.get(challenge)
            if issued_at is None:
                return "unknown"
            if time.monotonic() - issued_at > self.ttl_s:
                return "expired"
            return "issued"

    def consume(self, challenge: str) -> tuple[bool, str]:
        with self._lock:
            if challenge in self._consumed_at:
                return False, "replay_nonce"
            issued_at = self._issued_at.get(challenge)
            if issued_at is None:
                return False, "unknown_challenge"
            if time.monotonic() - issued_at > self.ttl_s:
                return False, "challenge_expired"
            self._consumed_at[challenge] = time.monotonic()
            return True, "ok"

    def _prune_locked(self) -> int:
        """删除超过两倍 TTL 的旧挑战；调用方必须已持锁。"""

        cutoff = time.monotonic() - 2 * self.ttl_s
        old_issued = [
            key for key, value in self._issued_at.items()
            if value < cutoff
        ]
        old_consumed = [
            key for key, value in self._consumed_at.items()
            if value < cutoff
        ]
        for key in old_issued:
            self._issued_at.pop(key, None)
        for key in old_consumed:
            self._consumed_at.pop(key, None)
        return len(old_issued) + len(old_consumed)

    def prune(self) -> int:
        """显式清理旧挑战，返回删除数量。"""

        with self._lock:
            return self._prune_locked()
