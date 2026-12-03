"""撤销状态真实性与运行时风险闭环测试。"""

from __future__ import annotations

import copy

from ssi_rac.access_control import PDP, PEP
from ssi_rac.anoncreds_system import (
    AnonCredsSSIEnvironment,
    SignedRevocationState,
)
from ssi_rac.risk import (
    RiskFeatures,
    RuntimeRiskController,
)


def _uniform_features(value: int) -> RiskFeatures:
    return RiskFeatures(
        vulnerability=value,
        firmware_gap=value,
        failure_rate=value,
        request_frequency=value,
        behavior_drift=value,
        network_risk=value,
        resource_sensitivity=value,
    )


def test_rm_signed_state_rejects_tamper_and_signed_rollback() -> None:
    """既拒绝未签名篡改，也拒绝重放 RM 过去真实签过的旧状态。"""

    env = AnonCredsSSIEnvironment(
        attributes_per_vc=4,
        revocation_capacity=20,
        holder_count=2,
    )
    receiver = env.new_revocation_state_receiver()

    env.hard_revoke("Sta", target_device_index=0)
    first = env.latest_signed_revocation_state()
    published_lists = {
        artifact.rev_reg_id: artifact.status_list
        for artifact in env.artifacts.values()
    }
    mismatched_lists = dict(published_lists)
    one_registry = next(iter(mismatched_lists))
    mismatched_lists[one_registry] = '{"forged":"status-list"}'
    assert env.new_revocation_state_receiver().accept(
        first,
        mismatched_lists,
    ) == (False, "status_list_digest_mismatch")
    assert receiver.accept(first, published_lists) == (True, "ok")

    tampered_payload = copy.deepcopy(first.payload)
    tampered_payload["timestamp"] = int(tampered_payload["timestamp"]) + 99
    tampered = SignedRevocationState(
        payload=tampered_payload,
        signature=first.signature,
    )
    assert receiver.accept(tampered) == (
        False,
        "invalid_revocation_state_signature",
    )

    # 再撤销另一类 VC，得到同一 RM 签发的更新状态。
    env.hard_revoke("Cap", target_device_index=0)
    second = env.latest_signed_revocation_state()
    assert receiver.accept(second) == (True, "ok")

    # first 的签名仍然是真的，但其时间戳/版本已经落后，必须拒绝。
    rollback_ok, rollback_reason = receiver.accept(first)
    assert not rollback_ok
    assert rollback_reason in {
        "stale_revocation_state_timestamp",
        "revocation_state_version_rollback",
    }


def test_runtime_controller_hysteresis_and_severity_mapping() -> None:
    full_scope = {
        "resources": ["sensor/temperature"],
        "actions": ["read", "write"],
    }
    controller = RuntimeRiskController(full_scope=full_scope)

    restricted = None
    for _ in range(5):
        decision = controller.update(_uniform_features(4500))
        if decision.issue_notice:
            restricted = decision
            break
    assert restricted is not None
    assert restricted.notice_status == "restricted"
    assert restricted.new_scope == {
        "resources": ["sensor/temperature"],
        "actions": ["read"],
    }

    # 风险下降不会立即恢复，需先低于恢复阈值并连续满足滞回窗口。
    recovered = None
    low_windows = 0
    for _ in range(20):
        low_windows += 1
        decision = controller.update(_uniform_features(0))
        if decision.issue_notice:
            recovered = decision
            break
    assert recovered is not None
    assert low_windows >= controller.policy.recovery_confirm_windows
    assert recovered.notice_status == "active"
    assert recovered.new_scope == full_scope

    high_controller = RuntimeRiskController(full_scope=full_scope)
    high_action = None
    for _ in range(5):
        decision = high_controller.update(_uniform_features(9000))
        if decision.notice_status == "suspended":
            high_action = decision
            break
    assert high_action is not None
    assert high_action.observation.state in {"suspended", "denied"}

    critical_controller = RuntimeRiskController(full_scope=full_scope)
    critical = critical_controller.update(
        RiskFeatures(),
        critical_override=True,
    )
    assert critical.notice_status == "suspended"
    assert critical.observation.state == "denied"
    assert critical.terminal


def test_runtime_controller_drives_signed_pdp_pep_notices() -> None:
    """验证真实闭环：风险决策 -> PDP 签名 -> PEP 验签并执行。"""

    env = AnonCredsSSIEnvironment(
        attributes_per_vc=4,
        revocation_capacity=10,
        holder_count=1,
    )
    context = env.new_context(risk_score_bp=500, risk_level="low")
    rbvp_session = env.generate_rbvp(context)
    ok, auth, reason = env.verify_rbvp(rbvp_session.rbvp, context)
    assert ok, reason
    assert auth is not None

    pdp = PDP("adaptive_pop_dual")
    _, rac = pdp.issue_rac(auth)
    assert rac is not None
    pep = PEP(pdp.public_key, "adaptive_pop_dual")
    controller = RuntimeRiskController(
        full_scope={
            "resources": list(rac.body["resources"]),
            # 加入 write，便于验证 restricted 通知确实把它收缩掉。
            "actions": ["read", "write"],
        }
    )

    restricted = None
    for _ in range(5):
        candidate = controller.update(_uniform_features(4500))
        if candidate.issue_notice:
            restricted = candidate
            break
    assert restricted is not None
    notice = controller.issue_signed_notice(
        pdp,
        rac.body["rac_id"],
        restricted,
        now=int(rac.body["issued_at"]) + 1,
        original_expires_at=int(rac.body["expires_at"]),
    )
    assert notice is not None
    assert pep.apply_state_notice(notice) == (True, "ok")
    assert pep.rac_status[rac.body["rac_id"]] == "restricted"
    assert pep.scope_overrides[rac.body["rac_id"]]["actions"] == ["read"]

    recovered = None
    for _ in range(20):
        candidate = controller.update(_uniform_features(0))
        if candidate.issue_notice:
            recovered = candidate
            break
    assert recovered is not None
    active_notice = controller.issue_signed_notice(
        pdp,
        rac.body["rac_id"],
        recovered,
        now=int(rac.body["issued_at"]) + 2,
        original_expires_at=int(rac.body["expires_at"]),
    )
    assert active_notice is not None
    assert pep.apply_state_notice(active_notice) == (True, "ok")
    assert pep.rac_status[rac.body["rac_id"]] == "active"
    assert pep.scope_overrides[rac.body["rac_id"]]["actions"] == [
        "read",
        "write",
    ]
    env.release_rbvp(rbvp_session.rbvp)
