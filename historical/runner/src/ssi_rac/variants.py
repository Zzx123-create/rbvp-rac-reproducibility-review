"""四个主要对比方案与五个消融开关。

所有方案共用同一套 AnonCreds、PDP、PEP 和序列化代码。消融时只关闭
目标机制，避免复制实现造成不公平比较。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable


@dataclass(frozen=True)
class SchemeConfig:
    """一个实验方案的功能开关。"""

    name: str
    label: str
    full_rbvp_each_access: bool = False
    token_type: str = "pop-rac"
    bind_proof_context: bool = True
    pop_bound: bool = True
    continuous_risk: bool = True
    adaptive_scope: bool = True
    adaptive_ttl: bool = True
    vc_rac_link: bool = True
    enforce_state_sequence: bool = True
    fixed_ttl_s: int = 60

    @property
    def uses_token(self) -> bool:
        """除每次完整 RBVP 基线外，其余方案都签发短期令牌。"""

        return not self.full_rbvp_each_access

    # 以下别名便于论文术语和旧配置同时阅读。
    @property
    def proof_context_binding(self) -> bool:
        return self.bind_proof_context

    @property
    def runtime_risk_updates(self) -> bool:
        return self.continuous_risk

    @property
    def revocation_version_link(self) -> bool:
        return self.vc_rac_link

    @property
    def state_sequence_check(self) -> bool:
        return self.enforce_state_sequence


SCHEMES: Dict[str, SchemeConfig] = {
    # B1：N 次访问执行 N 次真实 AnonCreds RBVP。
    "full_rbvp_each_access": SchemeConfig(
        name="full_rbvp_each_access",
        label="Full RBVP per access",
        full_rbvp_each_access=True,
        token_type="none",
    ),
    # B2：固定 TTL 的 PDP 签名 Bearer Token。
    "bearer_fixed": SchemeConfig(
        name="bearer_fixed",
        label="RBVP + bearer token",
        token_type="bearer",
        pop_bound=False,
        continuous_risk=False,
        adaptive_scope=False,
        adaptive_ttl=False,
        vc_rac_link=False,
        enforce_state_sequence=False,
        fixed_ttl_s=60,
    ),
    # B3：有 PoP，但无持续风险、动态 TTL 和硬撤销联动。
    "pop_fixed": SchemeConfig(
        name="pop_fixed",
        label="RBVP + fixed PoP-RAC",
        token_type="pop-rac",
        continuous_risk=False,
        adaptive_scope=False,
        adaptive_ttl=False,
        vc_rac_link=False,
        fixed_ttl_s=60,
    ),
    # P：论文完整方案。
    "adaptive_pop_dual": SchemeConfig(
        name="adaptive_pop_dual",
        label="Adaptive PoP-RAC + dual revocation",
    ),
    # A1：proof-request nonce 只保留新鲜基础挑战。
    "abl_no_context_binding": SchemeConfig(
        name="abl_no_context_binding",
        label="A1: no proof-transcript binding",
        bind_proof_context=False,
    ),
    # A2：只关闭临时 Ed25519 公钥绑定。
    "abl_no_pop": SchemeConfig(
        name="abl_no_pop",
        label="A2: no PoP binding",
        token_type="bearer-rac",
        pop_bound=False,
    ),
    # A3：只把动态 TTL 替换为固定 TTL。
    "abl_fixed_ttl": SchemeConfig(
        name="abl_fixed_ttl",
        label="A3: fixed TTL",
        adaptive_ttl=False,
        fixed_ttl_s=60,
    ),
    # A4：不检查撤销注册表版本，旧 RAC 等待自然过期。
    "abl_no_vc_rac_link": SchemeConfig(
        name="abl_no_vc_rac_link",
        label="A4: no VC-RAC version link",
        vc_rac_link=False,
    ),
    # A5：额外安全消融，展示 stateSeq 阻止已签名旧通知回滚。
    "abl_no_state_sequence": SchemeConfig(
        name="abl_no_state_sequence",
        label="A5: no state sequence",
        enforce_state_sequence=False,
    ),
}


ALIASES = {
    "bearer_token_fixed": "bearer_fixed",
    "pop_rac_fixed": "pop_fixed",
    "adaptive_pop_rac_dual": "adaptive_pop_dual",
    "abl_no_revocation_link": "abl_no_vc_rac_link",
}

BASELINE_SCHEMES = (
    "full_rbvp_each_access",
    "bearer_fixed",
    "pop_fixed",
    "adaptive_pop_dual",
)

ABLATION_SCHEMES = (
    "adaptive_pop_dual",
    "abl_no_context_binding",
    "abl_no_pop",
    "abl_fixed_ttl",
    "abl_no_vc_rac_link",
    "abl_no_state_sequence",
)

# 兼容另一组常用常量名。
BASELINE_NAMES = BASELINE_SCHEMES
ABLATION_NAMES = ABLATION_SCHEMES


def get_scheme(name: str | SchemeConfig) -> SchemeConfig:
    """按名称取得方案；已是 SchemeConfig 时原样返回。"""

    if isinstance(name, SchemeConfig):
        return name
    canonical = ALIASES.get(name, name)
    try:
        return SCHEMES[canonical]
    except KeyError as exc:
        raise ValueError(
            f"unknown scheme {name!r}; choose from {sorted(SCHEMES)}"
        ) from exc


def selected_schemes(names: Iterable[str]) -> list[SchemeConfig]:
    return [get_scheme(name) for name in names]
