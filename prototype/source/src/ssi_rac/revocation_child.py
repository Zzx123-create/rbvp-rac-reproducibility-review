"""一次独立的 AnonCreds VC 硬撤销样本。

每个子进程都创建全新 Schema、CL 凭证、CL_ACCUM 注册表和两个 Holder：
Holder 0 被撤销，Holder 1 是未撤销对照。初始化不计入撤销时延。
"""

from __future__ import annotations

import argparse
import json
import time

from .access_control import DeviceSession, PDP, PEP
from .anoncreds_system import (
    AnonCredsSSIEnvironment,
    RevocationStateReceiver,
)
from .variants import get_scheme


def elapsed_ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run one isolated VC hard-revocation sample"
    )
    parser.add_argument("--attrs", type=int, required=True)
    parser.add_argument("--capacity", type=int, required=True)
    parser.add_argument(
        "--vc-type",
        choices=["ID", "Cap", "Sta"],
        default="Sta",
    )
    args = parser.parse_args()

    env = AnonCredsSSIEnvironment(
        attributes_per_vc=args.attrs,
        revocation_capacity=args.capacity,
        holder_count=2,
    )

    # 撤销前签发一个活动 RAC，用来验证注册表级联动。
    scheme = get_scheme("adaptive_pop_dual")
    pdp = PDP(scheme)
    pep = PEP(pdp.public_key, scheme)
    pre_context = env.new_context()
    pre_session = env.generate_rbvp(pre_context, device_index=0)
    pre_ok, pre_auth, pre_reason = env.verify_rbvp(
        pre_session.rbvp,
        pre_context,
    )
    if not pre_ok or pre_auth is None:
        raise RuntimeError(f"pre-revocation RBVP failed: {pre_reason}")
    _, old_rac = pdp.issue_rac(pre_auth)
    if old_rac is None:
        raise RuntimeError("failed to issue pre-revocation RAC")
    old_device_session = DeviceSession(
        pre_session.ephemeral_private_key,
        old_rac,
        scheme,
    )

    # 只计状态列表更新、两个 Holder 的 witness 更新和状态签名。
    timing = env.hard_revoke(
        args.vc_type,
        target_device_index=0,
    )

    # 边缘缓存不能直接信任“当前版本”参数；先验证RM的Ed25519签名、
    # 三类状态列表摘要和单调版本，再把版本快照交给Verifier/PEP。
    receiver = RevocationStateReceiver(
        env.revocation_manager_public_key,
        expected_registry_ids=set(env.registry_versions),
    )
    state_verify_start = time.perf_counter_ns()
    state_accepted, state_reason = receiver.accept(
        env.latest_signed_revocation_state(),
        status_lists_by_registry={
            artifact.rev_reg_id: artifact.status_list
            for artifact in env.artifacts.values()
        },
    )
    state_verify_ms = elapsed_ms(state_verify_start)
    if not state_accepted:
        raise RuntimeError(
            f"signed revocation state rejected: {state_reason}"
        )
    trusted_versions = dict(receiver.latest_versions)

    cascade_start = time.perf_counter_ns()
    notices = pdp.cascade_registry_updates(trusted_versions)
    cascade_lookup_ms = elapsed_ms(cascade_start)

    apply_start = time.perf_counter_ns()
    applied, cascade_reasons = pep.apply_notices(notices)
    cascade_apply_ms = elapsed_ms(apply_start)

    old_request = old_device_session.make_request(
        pre_context.resource_id,
        pre_context.action,
    )
    old_effect, old_reason = pep.verify_and_enforce(
        old_request,
        trusted_versions,
    )

    # 被撤销 Holder 仍可能构造 presentation，但最新状态验证必须失败。
    revoked_context = env.new_context()
    revoked_generation_start = time.perf_counter_ns()
    revoked_session = env.generate_rbvp(
        revoked_context,
        device_index=0,
    )
    revoked_generation_ms = elapsed_ms(revoked_generation_start)
    revoked_verify_start = time.perf_counter_ns()
    revoked_ok, _, revoked_reason = env.verify_rbvp(
        revoked_session.rbvp,
        revoked_context,
    )
    revoked_verification_ms = elapsed_ms(revoked_verify_start)

    # 未撤销 Holder 已更新 witness，应在同一最新状态下继续通过。
    control_context = env.new_context()
    control_generation_start = time.perf_counter_ns()
    control_session = env.generate_rbvp(
        control_context,
        device_index=1,
    )
    control_generation_ms = elapsed_ms(control_generation_start)
    control_verify_start = time.perf_counter_ns()
    control_ok, _, control_reason = env.verify_rbvp(
        control_session.rbvp,
        control_context,
    )
    control_verification_ms = elapsed_ms(control_verify_start)

    for session in (
        pre_session,
        revoked_session,
        control_session,
    ):
        env.release_rbvp(session.rbvp)

    payload = {
        "vc_type": args.vc_type,
        **timing.to_dict(),
        # 下列名称明确指标边界，避免把同进程聚合开销称为分布式端到端。
        "rm_status_and_signature_ms": (
            timing.status_list_update_ms + timing.state_signature_ms
        ),
        "rm_state_verify_ms": state_verify_ms,
        "rm_state_accepted": state_accepted,
        "rm_state_reason": state_reason,
        "local_two_holder_update_total_ms": timing.total_ms,
        "cascade_lookup_ms": cascade_lookup_ms,
        "cascade_apply_ms": cascade_apply_ms,
        "local_total_with_cascade_ms": (
            timing.total_ms + cascade_lookup_ms + cascade_apply_ms
        ),
        "cascade_notice_count": len(notices),
        "cascade_applied_count": applied,
        "cascade_reasons": cascade_reasons,
        "old_rac_blocked": old_effect in {"reauth", "suspend", "deny"},
        "old_rac_reason": old_reason,
        "revoked_holder_generation_ms": revoked_generation_ms,
        "revoked_holder_generated": True,
        "revoked_verification_ms": revoked_verification_ms,
        "revoked_verifier_blocked": not revoked_ok,
        "revoked_reason": revoked_reason,
        "control_generation_ms": control_generation_ms,
        "control_verification_ms": control_verification_ms,
        "control_verifier_accepted": control_ok,
        "control_reason": control_reason,
    }
    print(json.dumps(payload, ensure_ascii=False))


if __name__ == "__main__":
    main()
