"""AnonCreds/CL 匿名凭证、RBVP 和 VC 硬撤销实现。

本文件是实验项目中计算量最大的部分，对应论文中的：

1. 三类 VC 的初始化和签发；
2. 风险绑定式可验证呈现 RBVP 的生成；
3. RBVP 的验证；
4. 基于 AnonCreds ``CL_ACCUM`` 的 VC 硬撤销和 witness 更新。

说明：
- AnonCreds 使用 CL 匿名凭证，可以实现选择性披露和不可关联呈现；
- 三类 VC 共用同一个 link secret，从而证明这些凭证属于同一设备；
- 撤销采用 AnonCreds 自带的动态累加器和 revocation state；
- Ed25519 临时会话密钥用于将后续 RAC 绑定到当前设备会话。
"""

from __future__ import annotations

import copy
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from anoncreds import (
    Credential,
    CredentialDefinition,
    CredentialOffer,
    CredentialRequest,
    CredentialRevocationConfig,
    CredentialRevocationState,
    PresentCredentials,
    Presentation,
    PresentationRequest,
    RevocationRegistryDefinition,
    RevocationStatusList,
    Schema,
    create_link_secret,
    encode_credential_attributes,
)


# AnonCreds Schema.create() 当前最多接受 125 个属性。把这个限制放在
# Python 层提前检查，可以避免正式实验运行到最后一个档位才由底层库报错。
ANONCREDS_MAX_SCHEMA_ATTRIBUTES = 125
from anoncreds import bindings as anon_bindings
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import (
    AccessContext,
    AuthResult,
    ChallengeStore,
    RBVP,
    anoncreds_nonce,
    canonical_json,
    public_key_b64,
    random_session_pid,
    sha256_hex,
    sign_b64,
    verify_b64,
)

# 三类可验证凭证：身份、能力、运行状态。
VC_TYPES = ("ID", "Cap", "Sta")

# 每类 VC 至少包含的基础属性。
BASE_ATTRIBUTES: Dict[str, list[str]] = {
    "ID": ["device_id", "manufacturer", "model", "device_class"],
    "Cap": ["resource_id", "action", "sec_level", "policy_id"],
    "Sta": ["firmware", "maintain", "check", "trust_base"],
}

# 实验设备的固定属性值。
BASE_VALUES: Dict[str, Dict[str, str]] = {
    "ID": {
        "device_id": "dev-001",
        "manufacturer": "JNU-Lab",
        "model": "IIoT-Sensor-X1",
        "device_class": "temperature_sensor",
    },
    "Cap": {
        "resource_id": "sensor/temperature",
        "action": "read",
        "sec_level": "2",
        "policy_id": "policy-v1",
    },
    "Sta": {
        "firmware": "1.4.2",
        "maintain": "valid",
        "check": "pass",
        "trust_base": "tpm-present",
    },
}

# RBVP 中实际选择性披露的属性。
# 其余属性继续隐藏，用来体现最小披露。
REQUESTED_ATTRIBUTES: Dict[str, list[str]] = {
    "ID": ["manufacturer", "device_class"],
    "Cap": ["resource_id", "action", "policy_id", "sec_level"],
    "Sta": ["firmware", "check", "maintain"],
}


@dataclass
class CredentialArtifacts:
    """Issuer 为某一类 VC 创建的全部公共/私有材料。"""

    schema_id: str
    cred_def_id: str
    rev_reg_id: str
    schema: Schema
    cred_def: CredentialDefinition
    cred_def_private: Any
    key_correctness_proof: Any
    rev_reg_def: RevocationRegistryDefinition
    rev_reg_def_private: Any
    status_list: RevocationStatusList
    status_version: int
    tails_path: str


@dataclass
class DeviceState:
    """资源受限设备在本地保存的凭证和密钥状态。"""

    device_id: str
    link_secret: str
    credentials: Dict[str, Credential]
    revocation_states: Dict[str, CredentialRevocationState]
    revocation_indices: Dict[str, int]
    did_private_key: Ed25519PrivateKey


@dataclass
class RBVPSession:
    """一次 RBVP 生成的结果，以及对应的临时会话私钥。"""

    rbvp: RBVP
    ephemeral_private_key: Ed25519PrivateKey


@dataclass(frozen=True)
class HardRevocationTiming:
    """一次 VC 硬撤销各阶段的耗时。"""

    status_list_update_ms: float
    witness_update_ms: float
    target_holder_witness_update_ms: float
    control_holder_witness_update_ms: float
    state_signature_ms: float
    total_ms: float

    def to_dict(self) -> Dict[str, float]:
        return {
            "status_list_update_ms": self.status_list_update_ms,
            "witness_update_ms": self.witness_update_ms,
            "target_holder_witness_update_ms": (
                self.target_holder_witness_update_ms
            ),
            "control_holder_witness_update_ms": (
                self.control_holder_witness_update_ms
            ),
            "state_signature_ms": self.state_signature_ms,
            "total_ms": self.total_ms,
        }


@dataclass(frozen=True)
class SignedRevocationState:
    """撤销管理器发布的“状态正文 + Ed25519 签名”。

    状态正文只包含公开的撤销注册表版本与状态列表摘要，不包含 Holder
    的隐藏 ``cred_rev_id``。接收方必须先验签，再把该状态交给 Verifier、
    PDP 或边缘缓存使用。
    """

    payload: Dict[str, Any]
    signature: str

    def detached_copy(self) -> "SignedRevocationState":
        """返回深拷贝，避免调用方意外修改环境内部保存的最新状态。"""

        return SignedRevocationState(
            payload=copy.deepcopy(self.payload),
            signature=str(self.signature),
        )


class RevocationStateReceiver:
    """验证并单调接收撤销状态的边缘侧缓存。

    仅验证 Ed25519 签名还不够：攻击者可以重放撤销管理器过去真实签过的
    旧状态。因此本对象还保存最近一次已接受的时间戳和版本向量，并拒绝
    时间戳倒退、任一注册表版本倒退以及没有版本进展的重复状态。
    """

    def __init__(
        self,
        revocation_manager_public_key,
        expected_registry_ids: Optional[set[str]] = None,
    ) -> None:
        self.public_key = revocation_manager_public_key
        self.expected_registry_ids = (
            set(expected_registry_ids)
            if expected_registry_ids is not None
            else None
        )
        self.latest_timestamp = -1
        self.latest_versions: Dict[str, int] = {}
        self.latest_state: Optional[SignedRevocationState] = None
        self._lock = threading.Lock()

    def _validate_payload(
        self,
        payload: Dict[str, Any],
    ) -> Tuple[bool, str, Dict[str, int], int]:
        """检查签名正文的结构，并返回规范化版本向量和时间戳。"""

        if payload.get("domain_separator") != "SSI-RAC-REVOCATION-v1":
            return False, "invalid_revocation_state_domain", {}, -1

        versions_raw = payload.get("versions")
        digests_raw = payload.get("status_list_digests")
        if not isinstance(versions_raw, dict) or not isinstance(
            digests_raw,
            dict,
        ):
            return False, "invalid_revocation_state_body", {}, -1

        try:
            timestamp = int(payload["timestamp"])
            versions = {
                str(registry_id): int(version)
                for registry_id, version in versions_raw.items()
            }
        except (KeyError, TypeError, ValueError):
            return False, "invalid_revocation_state_body", {}, -1

        if timestamp < 0 or any(version < 0 for version in versions.values()):
            return False, "invalid_revocation_state_body", {}, -1
        if not versions or set(digests_raw) != set(versions):
            return False, "invalid_revocation_state_body", {}, -1
        if self.expected_registry_ids is not None and (
            set(versions) != self.expected_registry_ids
        ):
            return False, "unexpected_revocation_registry_set", {}, -1

        for digest in digests_raw.values():
            text = str(digest)
            if len(text) != 64:
                return False, "invalid_status_list_digest", {}, -1
            try:
                int(text, 16)
            except ValueError:
                return False, "invalid_status_list_digest", {}, -1

        revoked_registry_id = str(
            payload.get("revoked_registry_id", "")
        )
        if revoked_registry_id not in versions:
            return False, "invalid_revoked_registry_id", {}, -1
        return True, "ok", versions, timestamp

    def accept(
        self,
        signed_state: SignedRevocationState,
        status_lists_by_registry: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        """验签并原子接收新状态；旧的已签名状态也会被拒绝。

        若同时传入从 VDR/缓存取得的状态列表，本方法还会比较其 SHA-256
        摘要，防止“签名正文是真的，但网络返回了另一份状态列表”。
        """

        payload = signed_state.payload
        if not verify_b64(
            self.public_key,
            signed_state.signature,
            canonical_json(payload),
        ):
            return False, "invalid_revocation_state_signature"

        valid, reason, versions, timestamp = self._validate_payload(payload)
        if not valid:
            return False, reason

        if status_lists_by_registry is not None:
            expected_digests = payload["status_list_digests"]
            if set(status_lists_by_registry) != set(expected_digests):
                return False, "status_list_registry_set_mismatch"
            for registry_id, status_list in (
                status_lists_by_registry.items()
            ):
                if hasattr(status_list, "to_json"):
                    serialized = status_list.to_json().encode("utf-8")
                elif isinstance(status_list, bytes):
                    serialized = status_list
                elif isinstance(status_list, str):
                    serialized = status_list.encode("utf-8")
                else:
                    serialized = canonical_json(status_list)
                if sha256_hex(serialized) != expected_digests[registry_id]:
                    return False, "status_list_digest_mismatch"

        with self._lock:
            if self.latest_state is not None:
                if timestamp <= self.latest_timestamp:
                    return False, "stale_revocation_state_timestamp"
                if set(versions) != set(self.latest_versions):
                    return False, "unexpected_revocation_registry_set"
                if any(
                    versions[registry_id]
                    < self.latest_versions[registry_id]
                    for registry_id in versions
                ):
                    return False, "revocation_state_version_rollback"
                if not any(
                    versions[registry_id]
                    > self.latest_versions[registry_id]
                    for registry_id in versions
                ):
                    return False, "revocation_state_has_no_version_progress"

            self.latest_timestamp = timestamp
            self.latest_versions = dict(versions)
            self.latest_state = signed_state.detached_copy()
        return True, "ok"


class AnonCredsSSIEnvironment:
    """完整的三类匿名凭证实验环境。

    每创建一个对象，就会：

    1. 为 ID/Cap/Sta 三类 VC 创建 Schema、Credential Definition 和撤销注册表；
    2. 默认按 holder_count 为多个 Holder 分别签发三类可撤销凭证；
    3. 为每个 Holder 创建三类凭证对应的 revocation state（witness 材料）。

    生命周期实验可设置 ``defer_issuance=True``，先只创建公共密码
    基础设施，再调用 :meth:`issue_holders`，从而把固定初始化成本和
    随 Holder 数量增长的签发成本分开测量。
    """

    def __init__(
        self,
        attributes_per_vc: int = 8,
        revocation_capacity: int = 100,
        holder_count: int = 2,
        work_dir: Optional[str] = None,
        defer_issuance: bool = False,
    ) -> None:
        if attributes_per_vc < 4:
            raise ValueError("attributes_per_vc must be at least 4")
        if attributes_per_vc > ANONCREDS_MAX_SCHEMA_ATTRIBUTES:
            raise ValueError(
                "attributes_per_vc cannot exceed "
                f"{ANONCREDS_MAX_SCHEMA_ATTRIBUTES}; this is the AnonCreds "
                "schema attribute limit"
            )

        self.attributes_per_vc = attributes_per_vc
        self.revocation_capacity = revocation_capacity
        if holder_count < 1:
            raise ValueError("holder_count must be at least 1")
        # AnonCreds 的撤销状态列表长度等于 max_cred_num，但索引 0 被
        # 保留；实际可签发索引为 1..max_cred_num-1。因此容量 C 最多
        # 容纳 C-1 个 Holder。把约束前置，避免底层库在批量签发中途报错。
        if holder_count >= revocation_capacity:
            raise ValueError(
                "holder_count must be smaller than revocation_capacity "
                "because AnonCreds reserves revocation index 0"
            )
        # holder_count 表示调用方希望在构造阶段签发的 Holder 数量。
        # 实际已签发数量由 self.holder_count 记录。生命周期实验可通过
        # defer_issuance=True 把固定基础设施初始化和批量签发分开计时。
        self.holder_count = 0
        self.issuer_id = "did:example:jnu-issuer"

        # tails 文件用于 AnonCreds 撤销证明和 witness 更新。
        self.work_dir = work_dir or tempfile.mkdtemp(prefix="ssi_rac_")
        os.makedirs(self.work_dir, exist_ok=True)

        self.artifacts: Dict[str, CredentialArtifacts] = {}
        self.device: Optional[DeviceState] = None
        self.devices: list[DeviceState] = []

        # Verifier 维护一次性挑战状态；验证成功时原子消费。
        self.challenge_store = ChallengeStore(ttl_s=120)

        # 三类状态列表必须使用同一时间戳，便于在一个 presentation 中验证。
        self.current_timestamp = int(time.time())

        # 撤销管理器用 Ed25519 对最新撤销状态摘要签名。
        self.revocation_manager_private_key = Ed25519PrivateKey.generate()
        self.revocation_manager_public_key = (
            self.revocation_manager_private_key.public_key()
        )
        self.last_revocation_state_payload: Optional[Dict[str, Any]] = None
        self.last_revocation_state_signature = ""

        self._setup_credential_infrastructure()
        if not defer_issuance:
            self.issue_holders(holder_count)

    def _attribute_names(self, vc_type: str) -> list[str]:
        """生成指定数量的属性名，用于属性数量扩展实验。"""

        base = list(BASE_ATTRIBUTES[vc_type])

        # 例如 attributes_per_vc=8 时，基础属性 4 个，再补 4 个实验属性。
        fillers = [
            f"{vc_type.lower()}_extra_{index:03d}"
            for index in range(self.attributes_per_vc - len(base))
        ]
        return base + fillers

    def _attribute_values(self, vc_type: str) -> Dict[str, str]:
        """为一类 VC 生成完整属性值。"""

        values = dict(BASE_VALUES[vc_type])
        for name in self._attribute_names(vc_type):
            values.setdefault(name, f"value-{name}")
        return values

    def _setup_credential_infrastructure(self) -> None:
        """为三类 VC 创建 Schema、CL 凭证定义和撤销注册表。"""

        for vc_type in VC_TYPES:
            schema_id = (
                f"schema:{vc_type.lower()}:{self.attributes_per_vc}:1.0"
            )
            cred_def_id = (
                f"creddef:{vc_type.lower()}:{self.attributes_per_vc}:tag"
            )
            rev_reg_id = (
                f"revreg:{vc_type.lower()}:{self.attributes_per_vc}:1"
            )

            # Schema 规定一类 VC 中有哪些属性。
            schema = Schema.create(
                f"{vc_type}-VC",
                "1.0",
                self.issuer_id,
                self._attribute_names(vc_type),
            )

            # 创建支持撤销的 CL 匿名凭证定义。
            cred_def, cred_def_private, key_proof = (
                CredentialDefinition.create(
                    schema_id,
                    schema,
                    self.issuer_id,
                    f"{vc_type}-tag",
                    "CL",
                    support_revocation=True,
                )
            )

            # 每一类 VC 使用独立 tails 目录和撤销注册表。
            tails_dir = os.path.join(
                self.work_dir,
                f"tails-{vc_type.lower()}",
            )
            os.makedirs(tails_dir, exist_ok=True)

            rev_reg_def, rev_reg_def_private = (
                RevocationRegistryDefinition.create(
                    cred_def_id,
                    cred_def,
                    self.issuer_id,
                    f"{vc_type}-rev-tag",
                    "CL_ACCUM",
                    self.revocation_capacity,
                    tails_dir_path=tails_dir,
                )
            )

            # issuance_by_default=True 表示凭证默认有效，撤销时再标记 revoked。
            status_list = RevocationStatusList.create(
                cred_def,
                rev_reg_id,
                rev_reg_def,
                rev_reg_def_private,
                self.issuer_id,
                issuance_by_default=True,
                timestamp=self.current_timestamp,
            )

            self.artifacts[vc_type] = CredentialArtifacts(
                schema_id=schema_id,
                cred_def_id=cred_def_id,
                rev_reg_id=rev_reg_id,
                schema=schema,
                cred_def=cred_def,
                cred_def_private=cred_def_private,
                key_correctness_proof=key_proof,
                rev_reg_def=rev_reg_def,
                rev_reg_def_private=rev_reg_def_private,
                status_list=status_list,
                status_version=0,
                tails_path=rev_reg_def.tails_location,
            )

    def issue_holders(self, count: int) -> None:
        """为多个 Holder 分别签发三类可撤销匿名凭证。

        每个 Holder 有独立 link secret；同一 Holder 的 ID/Cap/Sta 三类
        凭证共用这个秘密。默认签发两个 Holder，便于硬撤销实验同时验证：
        被撤销 Holder 在最新状态下失败，未撤销对照 Holder 更新 witness
        后仍然成功。
        """

        if count < 1:
            raise ValueError("count must be at least 1")

        start_index = len(self.devices)
        end_index = start_index + int(count)
        if end_index >= self.revocation_capacity:
            raise ValueError(
                "holder count must be smaller than revocation_capacity "
                "because AnonCreds reserves revocation index 0"
            )

        # 必须从已有设备数量继续编号，不能每次都从0开始；否则多次
        # issue_holders() 会重复使用撤销索引，破坏撤销实验的正确性。
        for holder_index in range(start_index, end_index):
            link_secret = create_link_secret()
            credentials: Dict[str, Credential] = {}
            revocation_states: Dict[str, CredentialRevocationState] = {}
            revocation_indices: Dict[str, int] = {}

            for vc_type in VC_TYPES:
                art = self.artifacts[vc_type]
                offer = CredentialOffer.create(
                    art.schema_id,
                    art.cred_def_id,
                    art.key_correctness_proof,
                )
                request, request_metadata = CredentialRequest.create(
                    secrets.token_hex(32),
                    None,
                    art.cred_def,
                    link_secret,
                    f"device-{holder_index}-link-secret",
                    offer,
                )

                # AnonCreds 撤销索引从 1 开始。
                revocation_index = holder_index + 1
                revocation_config = CredentialRevocationConfig(
                    art.rev_reg_def,
                    art.rev_reg_def_private,
                    art.status_list,
                    revocation_index,
                )

                values = self._attribute_values(vc_type)
                if vc_type == "ID":
                    values["device_id"] = f"dev-{holder_index + 1:03d}"

                credential = Credential.create(
                    art.cred_def,
                    art.cred_def_private,
                    offer,
                    request,
                    values,
                    revocation_config=revocation_config,
                )
                credential = credential.process(
                    request_metadata,
                    link_secret,
                    art.cred_def,
                    art.rev_reg_def,
                )
                actual_index = credential.rev_reg_index or revocation_index
                rev_state = CredentialRevocationState.create(
                    art.rev_reg_def,
                    art.status_list,
                    actual_index,
                    art.tails_path,
                )

                credentials[vc_type] = credential
                revocation_states[vc_type] = rev_state
                revocation_indices[vc_type] = actual_index

            self.devices.append(
                DeviceState(
                    device_id=f"dev-{holder_index + 1:03d}",
                    link_secret=link_secret,
                    credentials=credentials,
                    revocation_states=revocation_states,
                    revocation_indices=revocation_indices,
                    did_private_key=Ed25519PrivateKey.generate(),
                )
            )

        self.holder_count = len(self.devices)

        # 保留 device 别名，方便旧调用方默认使用第一个 Holder。
        self.device = self.devices[0] if self.devices else None

    def _issue_device_credentials(self) -> None:
        """兼容旧调用方：额外签发一个 Holder。

        新代码应直接调用 :meth:`issue_holders`。该兼容入口只负责签发
        一个 Holder，避免历史代码因私有方法消失而立即报错。
        """

        self.issue_holders(1)

    @property
    def schemas(self) -> Dict[str, Schema]:
        """以 schema_id 为键返回三类 Schema。"""

        return {
            art.schema_id: art.schema
            for art in self.artifacts.values()
        }

    @property
    def cred_defs(self) -> Dict[str, CredentialDefinition]:
        """以 cred_def_id 为键返回三类凭证定义。"""

        return {
            art.cred_def_id: art.cred_def
            for art in self.artifacts.values()
        }

    @property
    def rev_reg_defs(self) -> Dict[str, RevocationRegistryDefinition]:
        """以 rev_reg_id 为键返回三类撤销注册表定义。"""

        return {
            art.rev_reg_id: art.rev_reg_def
            for art in self.artifacts.values()
        }

    @property
    def status_lists(self) -> list[RevocationStatusList]:
        """返回当前三类撤销状态列表。"""

        return [self.artifacts[vc_type].status_list for vc_type in VC_TYPES]

    def registry_id_for_type(self, vc_type: str) -> str:
        """返回某类 VC 使用的撤销注册表 ID。"""

        if vc_type not in VC_TYPES:
            raise ValueError(f"unknown vc_type: {vc_type}")
        return self.artifacts[vc_type].rev_reg_id

    @property
    def registry_versions(self) -> Dict[str, int]:
        """返回撤销注册表 ID 到当前版本的映射。

        这里没有单个凭证的隐藏撤销索引。RAC 联动采用注册表级依赖，
        与标准 AnonCreds 的隐私边界一致。
        """

        return {
            self.artifacts[vc_type].rev_reg_id: (
                self.artifacts[vc_type].status_version
            )
            for vc_type in VC_TYPES
        }

    @property
    def revocation_versions(self) -> Dict[str, int]:
        """兼容旧调用方的别名。"""

        return self.registry_versions

    def new_context(
        self,
        resource_id: str = "sensor/temperature",
        action: str = "read",
        policy_id: str = "policy-v1",
        risk_score_bp: int = 1000,
        risk_level: str = "low",
        domain: str = "factory-a",
        verifier_id: str = "edge-verifier-a",
    ) -> AccessContext:
        """为一次新的 RBVP 认证生成访问上下文。"""

        return AccessContext(
            resource_id=resource_id,
            action=action,
            policy_id=policy_id,
            risk_score_bp=max(0, min(10000, int(risk_score_bp))),
            risk_level=risk_level,
            epoch=int(time.time() // 60),
            nonce=self.challenge_store.issue(),
            domain=domain,
            verifier_id=verifier_id,
        )

    def _presentation_request(
        self,
        context: AccessContext,
        pid: str,
        ephemeral_public_key: str,
        revocation_timestamp: int,
        bind_proof_context: bool = True,
    ) -> PresentationRequest:
        """构造与当前访问上下文绑定的 AnonCreds 呈现请求。"""

        requested: Dict[str, Dict[str, Any]] = {}

        # 为每一项需要披露的属性建立 referent。
        for vc_type in VC_TYPES:
            art = self.artifacts[vc_type]
            for attr in REQUESTED_ATTRIBUTES[vc_type]:
                referent = f"{vc_type.lower()}_{attr}"
                requested[referent] = {
                    "name": attr,
                    "restrictions": [
                        {"cred_def_id": art.cred_def_id}
                    ],
                }

        if bind_proof_context:
            # 完整方案：将 Verifier 基础挑战、audience、上下文、随机 pid、
            # 会话公钥和注册表版本共同绑定到合法的 80-bit nonce。
            nonce = anoncreds_nonce(
                "RBVP-PROOF-v2",
                context.verifier_id,
                context.nonce,
                context.to_dict(),
                pid,
                ephemeral_public_key,
                self.registry_versions,
                revocation_timestamp,
            )
        else:
            # A1 消融：仍保留新鲜基础挑战，但不把上下文、epk、pid 和
            # 撤销版本纳入 AnonCreds proof request。
            nonce = anoncreds_nonce(
                "RBVP-A1-NO-CONTEXT",
                context.nonce,
            )

        return PresentationRequest.load(
            {
                "name": "risk-bound-vp",
                "version": "1.0",
                "nonce": nonce,
                "requested_attributes": requested,
                "requested_predicates": {},
                "non_revoked": {
                    "from": revocation_timestamp,
                    "to": revocation_timestamp,
                },
            }
        )

    @staticmethod
    def _pop_message(
        context: AccessContext,
        pid: str,
        ephemeral_public_key: str,
        presentation: Presentation,
        registry_versions: Dict[str, int],
        revocation_timestamp: int,
    ) -> bytes:
        """构造会话临时私钥持有证明签署的完整转录。"""

        proof_digest = sha256_hex(
            presentation.to_json().encode("utf-8")
        )
        return canonical_json(
            {
                "domain_separator": "RBVP-POP-v2",
                "base_challenge": context.nonce,
                "context": context.to_dict(),
                "pid": pid,
                "ephemeral_public_key": ephemeral_public_key,
                "presentation_digest": proof_digest,
                "registry_versions": registry_versions,
                "revocation_timestamp": revocation_timestamp,
            }
        )

    def generate_rbvp(
        self,
        context: AccessContext,
        device_index: int = 0,
        bind_proof_context: bool = True,
    ) -> RBVPSession:
        """Holder 生成风险绑定式可验证呈现 RBVP。"""

        try:
            device = self.devices[device_index]
        except IndexError as exc:
            raise ValueError("invalid device_index") from exc

        # 每次认证生成新的临时会话密钥，后续 RAC 绑定该公钥。
        ephemeral_private = Ed25519PrivateKey.generate()
        ephemeral_public = public_key_b64(
            ephemeral_private.public_key()
        )
        pid = random_session_pid()

        timestamp = self.current_timestamp
        request = self._presentation_request(
            context,
            pid,
            ephemeral_public,
            timestamp,
            bind_proof_context=bind_proof_context,
        )

        try:
            present = PresentCredentials()

            # 把三类凭证及其撤销 witness 添加到同一个 presentation。
            for vc_type in VC_TYPES:
                referents = [
                    f"{vc_type.lower()}_{attr}"
                    for attr in REQUESTED_ATTRIBUTES[vc_type]
                ]
                present.add_attributes(
                    device.credentials[vc_type],
                    *referents,
                    reveal=True,
                    timestamp=timestamp,
                    rev_state=device.revocation_states[vc_type],
                )

            presentation = Presentation.create(
                request,
                present,
                None,
                device.link_secret,
                self.schemas,
                self.cred_defs,
            )
        finally:
            # AnonCreds 使用 Rust 原生对象，需要手动释放 request 句柄。
            anon_bindings.object_free(request.handle)

        # PoP 只证明控制当前临时私钥，不等同于 DID 长期私钥控制权。
        holder_message = self._pop_message(
            context,
            pid,
            ephemeral_public,
            presentation,
            self.registry_versions,
            timestamp,
        )
        holder_signature = sign_b64(
            ephemeral_private,
            holder_message,
        )

        rbvp = RBVP(
            pid=pid,
            ephemeral_public_key=ephemeral_public,
            context=context,
            revocation_timestamp=timestamp,
            registry_versions=self.registry_versions,
            presentation=presentation,
            holder_signature=holder_signature,
        )
        return RBVPSession(
            rbvp=rbvp,
            ephemeral_private_key=ephemeral_private,
        )

    @staticmethod
    def _extract_disclosed(
        presentation: Presentation,
    ) -> Dict[str, str]:
        """提取披露属性，并显式验证 raw 与 encoded 一致。

        AnonCreds 密码证明绑定 encoded 值；raw 是供业务层阅读的文本。
        如果业务代码只读取 raw，攻击者可能尝试保留 encoded 而替换 raw。
        """

        data = presentation.to_dict()
        revealed = data.get(
            "requested_proof",
            {},
        ).get("revealed_attrs", {})

        disclosed: Dict[str, str] = {}
        for referent, item in revealed.items():
            raw = str(item.get("raw", ""))
            encoded = str(item.get("encoded", ""))
            expected_encoded = encode_credential_attributes(
                {"value": raw}
            )["value"]
            if expected_encoded != encoded:
                raise ValueError(f"raw_encoded_mismatch:{referent}")
            disclosed[referent] = raw
        return disclosed

    def verify_rbvp(
        self,
        rbvp: RBVP,
        expected_context: AccessContext,
        bind_proof_context: bool = True,
        consume_challenge: bool = True,
        challenge_store: Optional[ChallengeStore] = None,
    ) -> Tuple[bool, Optional[AuthResult], str]:
        """Verifier 验证 RBVP，并在成功时返回 AuthResult。"""

        # 1. 当前请求上下文必须与 RBVP 中绑定的上下文完全一致。
        if rbvp.context.to_dict() != expected_context.to_dict():
            return False, None, "context_mismatch"

        store = challenge_store or self.challenge_store
        challenge_status = store.status(rbvp.context.nonce)
        if challenge_status == "consumed":
            return False, None, "replay_nonce"
        if challenge_status == "expired":
            return False, None, "challenge_expired"
        if challenge_status == "unknown":
            return False, None, "unknown_challenge"

        # 3. 撤销时间戳和版本必须为当前状态。
        if rbvp.revocation_timestamp != self.current_timestamp:
            return False, None, "stale_revocation_timestamp"
        if rbvp.registry_versions != self.registry_versions:
            return False, None, "stale_revocation_version"

        # 4. 重新构造完全相同的 presentation request。
        request = self._presentation_request(
            rbvp.context,
            rbvp.pid,
            rbvp.ephemeral_public_key,
            rbvp.revocation_timestamp,
            bind_proof_context=bind_proof_context,
        )

        try:
            try:
                # 这里同时验证：CL 签名、选择性披露、link secret 绑定和未撤销证明。
                valid_proof = rbvp.presentation.verify(
                    request,
                    self.schemas,
                    self.cred_defs,
                    self.rev_reg_defs,
                    self.status_lists,
                )
            except Exception:
                valid_proof = False
        finally:
            anon_bindings.object_free(request.handle)

        if not valid_proof:
            return False, None, "anoncreds_proof_invalid_or_revoked"

        # 5. 验证临时会话密钥持有证明。
        holder_message = self._pop_message(
            rbvp.context,
            rbvp.pid,
            rbvp.ephemeral_public_key,
            rbvp.presentation,
            rbvp.registry_versions,
            rbvp.revocation_timestamp,
        )

        # 局部导入避免模块初始化时的循环依赖。
        from .core import load_public_key

        try:
            ephemeral_key = load_public_key(rbvp.ephemeral_public_key)
        except Exception:
            return False, None, "invalid_ephemeral_key"
        if not verify_b64(
            ephemeral_key,
            rbvp.holder_signature,
            holder_message,
        ):
            return False, None, "holder_pop_invalid"

        # 6. 检查披露属性与当前资源、动作、策略和运行状态一致。
        try:
            disclosed = self._extract_disclosed(rbvp.presentation)
        except ValueError as exc:
            return False, None, str(exc)
        required_checks = {
            "cap_resource_id": rbvp.context.resource_id,
            "cap_action": rbvp.context.action,
            "cap_policy_id": rbvp.context.policy_id,
            "sta_check": "pass",
        }

        for referent, expected in required_checks.items():
            if disclosed.get(referent) != expected:
                return False, None, f"claim_mismatch:{referent}"

        # 只有所有密码和业务检查通过后，才原子消费 Verifier challenge。
        if consume_challenge:
            consumed, reason = store.consume(rbvp.context.nonce)
            if not consumed:
                return False, None, reason

        return (
            True,
            AuthResult(
                pid=rbvp.pid,
                ephemeral_public_key=rbvp.ephemeral_public_key,
                disclosed=disclosed,
                context=rbvp.context,
                rbvp_digest=rbvp.digest(),
                registry_dependencies=dict(rbvp.registry_versions),
            ),
            "ok",
        )

    def mixed_holder_presentation_is_valid(
        self,
        context: AccessContext,
        bind_proof_context: bool = True,
    ) -> bool:
        """尝试把两个 Holder 的三类凭证拼成一个呈现。

        ID 来自 Holder 0，Cap/Sta 来自 Holder 1。因为 link secret 不同，
        创建或验证应失败。返回 True 表示攻击意外成功。
        """

        if len(self.devices) < 2:
            raise RuntimeError("mixed-holder test requires holder_count >= 2")

        ephemeral_private = Ed25519PrivateKey.generate()
        ephemeral_public = public_key_b64(
            ephemeral_private.public_key()
        )
        pid = random_session_pid()
        request = self._presentation_request(
            context,
            pid,
            ephemeral_public,
            self.current_timestamp,
            bind_proof_context=bind_proof_context,
        )
        presentation: Optional[Presentation] = None
        try:
            present = PresentCredentials()
            source_by_type = {
                "ID": self.devices[0],
                "Cap": self.devices[1],
                "Sta": self.devices[1],
            }
            for vc_type in VC_TYPES:
                device = source_by_type[vc_type]
                referents = [
                    f"{vc_type.lower()}_{attr}"
                    for attr in REQUESTED_ATTRIBUTES[vc_type]
                ]
                present.add_attributes(
                    device.credentials[vc_type],
                    *referents,
                    reveal=True,
                    timestamp=self.current_timestamp,
                    rev_state=device.revocation_states[vc_type],
                )
            presentation = Presentation.create(
                request,
                present,
                None,
                self.devices[0].link_secret,
                self.schemas,
                self.cred_defs,
            )
            return bool(
                presentation.verify(
                    request,
                    self.schemas,
                    self.cred_defs,
                    self.rev_reg_defs,
                    self.status_lists,
                )
            )
        except Exception:
            return False
        finally:
            anon_bindings.object_free(request.handle)
            if presentation is not None:
                self.release_rbvp(
                    RBVP(
                        pid=pid,
                        ephemeral_public_key=ephemeral_public,
                        context=context,
                        revocation_timestamp=self.current_timestamp,
                        registry_versions=self.registry_versions,
                        presentation=presentation,
                        holder_signature="",
                    )
                )

    @staticmethod
    def release_rbvp(rbvp: RBVP) -> None:
        """显式释放 AnonCreds presentation 的原生内存。"""

        presentation = rbvp.presentation

        # 防止同一个原生句柄被重复释放。
        if getattr(presentation, "_released", False):
            return

        anon_bindings.object_free(presentation.handle)
        setattr(presentation, "_released", True)

    def _revocation_state_payload(
        self,
        revoked_vc_type: str,
        timestamp: int,
    ) -> Dict[str, Any]:
        """构造供撤销管理器签名的最新状态摘要。"""

        revoked_artifact = self.artifacts[revoked_vc_type]
        return {
            "domain_separator": "SSI-RAC-REVOCATION-v1",
            "issuer_id": self.issuer_id,
            "revoked_vc_type": revoked_vc_type,
            "revoked_registry_id": revoked_artifact.rev_reg_id,
            "timestamp": timestamp,
            "versions": self.revocation_versions,
            "status_list_digests": {
                self.artifacts[vc_type].rev_reg_id: sha256_hex(
                    self.artifacts[vc_type]
                    .status_list
                    .to_json()
                    .encode("utf-8")
                )
                for vc_type in VC_TYPES
            },
        }

    def latest_signed_revocation_state(self) -> SignedRevocationState:
        """返回撤销管理器最近一次签发的状态副本。"""

        if self.last_revocation_state_payload is None:
            raise RuntimeError("no hard-revocation state has been published")
        return SignedRevocationState(
            payload=copy.deepcopy(self.last_revocation_state_payload),
            signature=self.last_revocation_state_signature,
        )

    def new_revocation_state_receiver(self) -> RevocationStateReceiver:
        """创建绑定本 RM 公钥和三类注册表 ID 的可信接收缓存。"""

        return RevocationStateReceiver(
            self.revocation_manager_public_key,
            expected_registry_ids=set(self.registry_versions),
        )

    def hard_revoke(
        self,
        vc_type: str = "Sta",
        target_device_index: int = 0,
    ) -> HardRevocationTiming:
        """撤销一类 VC，并更新三类凭证的 revocation state。

        为什么三类状态都要更新到相同时间戳？
        因为一个 RBVP 同时使用三类凭证。如果三类状态时间戳不一致，
        AnonCreds 在同一个 presentation request 中无法一致验证。
        """

        if vc_type not in VC_TYPES:
            raise ValueError(f"unknown vc_type: {vc_type}")
        if not self.devices:
            raise RuntimeError("device is not initialized")
        try:
            target_device = self.devices[target_device_index]
        except IndexError as exc:
            raise ValueError("invalid target_device_index") from exc

        total_start = time.perf_counter_ns()
        new_timestamp = max(
            self.current_timestamp + 1,
            int(time.time()) + 1,
        )

        # 保存旧状态，witness 更新时需要 old_state 和 old_status_list。
        old_lists: Dict[str, RevocationStatusList] = {}
        old_states = [
            dict(device.revocation_states)
            for device in self.devices
        ]

        # 阶段 1：更新三类撤销状态列表。
        status_start = time.perf_counter_ns()
        for current_type in VC_TYPES:
            art = self.artifacts[current_type]
            old_lists[current_type] = RevocationStatusList.load(
                art.status_list.to_json()
            )

            if current_type == vc_type:
                # 对目标 VC 的撤销索引 1 执行正式撤销。
                art.status_list = art.status_list.update(
                    art.cred_def,
                    art.rev_reg_def,
                    art.rev_reg_def_private,
                    issued=None,
                    revoked=[
                        target_device.revocation_indices[current_type]
                    ],
                    timestamp=new_timestamp,
                )
                art.status_version += 1
            else:
                # 未撤销的两类凭证也推进到同一新时间戳。
                art.status_list = art.status_list.update(
                    art.cred_def,
                    art.rev_reg_def,
                    art.rev_reg_def_private,
                    issued=None,
                    revoked=None,
                    timestamp=new_timestamp,
                )

        status_list_update_ms = (
            time.perf_counter_ns() - status_start
        ) / 1_000_000.0

        # 阶段 2：根据新状态列表更新三类 witness/revocation state。
        witness_start = time.perf_counter_ns()
        per_holder_witness_ms: list[float] = []
        for device_index, device in enumerate(self.devices):
            holder_start = time.perf_counter_ns()
            for current_type in VC_TYPES:
                art = self.artifacts[current_type]
                device.revocation_states[current_type] = (
                    CredentialRevocationState.create(
                        art.rev_reg_def,
                        art.status_list,
                        device.revocation_indices[current_type],
                        art.tails_path,
                        old_states[device_index][current_type],
                        old_lists[current_type],
                    )
                )
            per_holder_witness_ms.append(
                (time.perf_counter_ns() - holder_start) / 1_000_000.0
            )

        witness_update_ms = (
            time.perf_counter_ns() - witness_start
        ) / 1_000_000.0

        self.current_timestamp = new_timestamp

        # 阶段 3：撤销管理器对最新状态摘要进行 Ed25519 签名。
        signature_start = time.perf_counter_ns()
        payload = self._revocation_state_payload(
            vc_type,
            new_timestamp,
        )
        self.last_revocation_state_payload = copy.deepcopy(payload)
        self.last_revocation_state_signature = sign_b64(
            self.revocation_manager_private_key,
            canonical_json(payload),
        )
        state_signature_ms = (
            time.perf_counter_ns() - signature_start
        ) / 1_000_000.0

        total_ms = (
            time.perf_counter_ns() - total_start
        ) / 1_000_000.0

        return HardRevocationTiming(
            status_list_update_ms=status_list_update_ms,
            witness_update_ms=witness_update_ms,
            target_holder_witness_update_ms=(
                per_holder_witness_ms[target_device_index]
            ),
            control_holder_witness_update_ms=(
                per_holder_witness_ms[1]
                if len(per_holder_witness_ms) > 1
                else 0.0
            ),
            state_signature_ms=state_signature_ms,
            total_ms=total_ms,
        )
