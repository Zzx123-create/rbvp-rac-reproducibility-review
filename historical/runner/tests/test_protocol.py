"""密码协议、基线漏洞、消融归因和撤销一致性测试。"""

from __future__ import annotations

import concurrent.futures

import pytest

from anoncreds import Presentation
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from ssi_rac.access_control import DeviceSession, PDP, PEP
from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment
from ssi_rac.core import (
    ChallengeStore,
    RBVP,
    public_key_b64,
    sha256_hex,
    sign_b64,
)
from ssi_rac.experiments import _substituted_rbvp, validate_config
from ssi_rac.variants import get_scheme


def test_anoncreds_schema_attribute_limit_is_rejected_early() -> None:
    """超过 125 个属性时应在启动阶段给出可读错误，而非底层堆栈。"""

    config = {
        "seed": 1,
        "attributes_per_vc": [126],
        "access_counts": [1],
        "warmup": 0,
        "repetitions": 1,
        "baseline_schemes": ["adaptive_pop_dual"],
        "ablation_schemes": ["adaptive_pop_dual"],
        "revocation_capacity": 10,
    }
    with pytest.raises(ValueError, match="cannot exceed 125"):
        validate_config(config)
    with pytest.raises(ValueError, match="cannot exceed 125"):
        AnonCredsSSIEnvironment(attributes_per_vc=126)


def _verified(env, scheme_name: str):
    scheme = get_scheme(scheme_name)
    context = env.new_context()
    session = env.generate_rbvp(
        context,
        bind_proof_context=scheme.bind_proof_context,
    )
    ok, auth, reason = env.verify_rbvp(
        session.rbvp,
        context,
        bind_proof_context=scheme.bind_proof_context,
    )
    assert ok, reason
    assert auth is not None
    return scheme, context, session, auth


def test_normal_flow_and_rbvp_replay(env) -> None:
    scheme = get_scheme("adaptive_pop_dual")
    context = env.new_context()
    session = env.generate_rbvp(context)
    ok, auth, reason = env.verify_rbvp(session.rbvp, context)
    assert ok, reason
    assert auth is not None
    replay_ok, _, replay_reason = env.verify_rbvp(
        session.rbvp,
        context,
    )
    assert not replay_ok
    assert replay_reason == "replay_nonce"

    pdp = PDP(scheme)
    _, rac = pdp.issue_rac(auth)
    assert rac is not None
    request = DeviceSession(
        session.ephemeral_private_key,
        rac,
        scheme,
    ).make_request(context.resource_id, context.action)
    effect, access_reason = PEP(
        pdp.public_key,
        scheme,
    ).verify_and_enforce(request, env.registry_versions)
    assert effect == "permit", access_reason
    env.release_rbvp(session.rbvp)


def test_challenge_store_atomic_consume() -> None:
    store = ChallengeStore(ttl_s=30)
    nonce = store.issue()

    def consume_once():
        return store.consume(nonce)

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=2
    ) as executor:
        results = list(executor.map(lambda _: consume_once(), range(2)))
    assert sum(int(ok) for ok, _ in results) == 1
    assert sorted(reason for _, reason in results) == [
        "ok",
        "replay_nonce",
    ]


def test_mixed_holder_credentials_fail(env) -> None:
    context = env.new_context()
    assert not env.mixed_holder_presentation_is_valid(context)


def test_epk_binding_ablation_has_expected_vulnerability(env) -> None:
    for scheme_name, expected in (
        ("adaptive_pop_dual", False),
        ("abl_no_context_binding", True),
    ):
        scheme = get_scheme(scheme_name)
        context = env.new_context()
        session = env.generate_rbvp(
            context,
            bind_proof_context=scheme.bind_proof_context,
        )
        substituted = _substituted_rbvp(env, session)
        accepted, _, _ = env.verify_rbvp(
            substituted,
            context,
            bind_proof_context=scheme.bind_proof_context,
        )
        assert accepted is expected
        env.release_rbvp(session.rbvp)


def test_raw_encoded_mismatch_is_rejected(env) -> None:
    context = env.new_context()
    session = env.generate_rbvp(context)
    data = session.rbvp.presentation.to_dict()
    revealed = data["requested_proof"]["revealed_attrs"]
    referent = next(iter(revealed))
    revealed[referent]["raw"] = "forged-business-text"
    presentation = Presentation.load(data)
    tampered = RBVP(
        pid=session.rbvp.pid,
        ephemeral_public_key=session.rbvp.ephemeral_public_key,
        context=context,
        revocation_timestamp=session.rbvp.revocation_timestamp,
        registry_versions=dict(session.rbvp.registry_versions),
        presentation=presentation,
        holder_signature="",
    )
    tampered.holder_signature = sign_b64(
        session.ephemeral_private_key,
        env._pop_message(
            context,
            tampered.pid,
            tampered.ephemeral_public_key,
            presentation,
            tampered.registry_versions,
            tampered.revocation_timestamp,
        ),
    )
    accepted, _, reason = env.verify_rbvp(tampered, context)
    assert not accepted
    assert reason.startswith(
        ("raw_encoded_mismatch", "anoncreds_proof_invalid")
    )
    env.release_rbvp(tampered)
    env.release_rbvp(session.rbvp)


def test_bearer_theft_succeeds_but_pop_theft_fails(env) -> None:
    for scheme_name, expected in (
        ("bearer_fixed", True),
        ("adaptive_pop_dual", False),
    ):
        scheme, context, session, auth = _verified(
            env,
            scheme_name,
        )
        pdp = PDP(scheme)
        _, rac = pdp.issue_rac(auth)
        assert rac is not None
        attacker_key = Ed25519PrivateKey.generate()
        request = DeviceSession(
            attacker_key if scheme.pop_bound else None,
            rac,
            scheme,
        ).make_request(context.resource_id, context.action)
        effect, _ = PEP(
            pdp.public_key,
            scheme,
        ).verify_and_enforce(request, env.registry_versions)
        assert (effect in {"permit", "limited_permit"}) is expected
        env.release_rbvp(session.rbvp)


def test_pep_replay_check_is_atomic(env) -> None:
    scheme, context, session, auth = _verified(
        env,
        "adaptive_pop_dual",
    )
    pdp = PDP(scheme)
    _, rac = pdp.issue_rac(auth)
    assert rac is not None
    request = DeviceSession(
        session.ephemeral_private_key,
        rac,
        scheme,
    ).make_request(context.resource_id, context.action)
    pep = PEP(pdp.public_key, scheme)

    def verify_once():
        return pep.verify_and_enforce(request, env.registry_versions)

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=2
    ) as executor:
        results = list(executor.map(lambda _: verify_once(), range(2)))
    accepted = sum(
        int(effect in {"permit", "limited_permit"})
        for effect, _ in results
    )
    assert accepted == 1
    env.release_rbvp(session.rbvp)


def test_pep_enforces_its_own_local_audience(env) -> None:
    """合法 RAC 也不能被转发到 audience 不同的另一个 PEP。"""

    scheme, context, session, auth = _verified(
        env,
        "adaptive_pop_dual",
    )
    pdp = PDP(scheme)
    _, rac = pdp.issue_rac(auth)
    assert rac is not None
    request = DeviceSession(
        session.ephemeral_private_key,
        rac,
        scheme,
    ).make_request(context.resource_id, context.action)

    wrong_pep = PEP(
        pdp.public_key,
        scheme,
        local_audience="edge-verifier-b",
    )
    effect, reason = wrong_pep.verify_and_enforce(
        request,
        env.registry_versions,
    )
    assert effect == "deny"
    assert reason == "token_audience_mismatch"

    correct_pep = PEP(
        pdp.public_key,
        scheme,
        local_audience=context.verifier_id,
    )
    effect, reason = correct_pep.verify_and_enforce(
        request,
        env.registry_versions,
    )
    assert effect == "permit", reason
    env.release_rbvp(session.rbvp)


def test_pep_recomputes_actual_payload_hash(env) -> None:
    """正文变化但已签名 body_hash 不变时，PEP 必须发现篡改。"""

    scheme, context, session, auth = _verified(
        env,
        "adaptive_pop_dual",
    )
    pdp = PDP(scheme)
    _, rac = pdp.issue_rac(auth)
    assert rac is not None
    device = DeviceSession(
        session.ephemeral_private_key,
        rac,
        scheme,
    )

    request = device.make_request(
        context.resource_id,
        context.action,
        payload={"command": "open", "value": 1},
    )
    # 攻击者只改业务正文，无法重签 request 中的 body_hash。
    request.payload = {"command": "close", "value": 1}
    effect, reason = PEP(
        pdp.public_key,
        scheme,
    ).verify_and_enforce(request, env.registry_versions)
    assert effect == "deny"
    assert reason == "body_hash_mismatch"

    # 兼容正文由 HTTP/MQTT 层单独承载的调用方式。
    detached_body = b"machine-command:open"
    detached_request = device.make_request(
        context.resource_id,
        context.action,
        body_hash=sha256_hex(detached_body),
    )
    assert detached_request.payload is None
    detached_pep = PEP(pdp.public_key, scheme)
    effect, reason = detached_pep.verify_and_enforce(
        detached_request,
        env.registry_versions,
        actual_body=detached_body,
    )
    assert effect == "permit", reason

    missing_effect, missing_reason = PEP(
        pdp.public_key,
        scheme,
    ).verify_and_enforce(
        detached_request,
        env.registry_versions,
    )
    assert missing_effect == "deny"
    assert missing_reason == "missing_actual_body"
    env.release_rbvp(session.rbvp)


def test_pep_enforces_signed_rate_limit_obligation(env) -> None:
    """中风险 RAC 的每分钟 30 次义务必须由 PEP 真正执行。"""

    scheme = get_scheme("adaptive_pop_dual")
    context = env.new_context(
        risk_score_bp=4000,
        risk_level="medium",
    )
    rbvp_session = env.generate_rbvp(context)
    ok, auth, reason = env.verify_rbvp(
        rbvp_session.rbvp,
        context,
    )
    assert ok, reason
    assert auth is not None

    pdp = PDP(scheme)
    decision, rac = pdp.issue_rac(auth)
    assert decision.effect == "shrink"
    assert decision.obligation["max_rate_per_minute"] == 30
    assert rac is not None

    device = DeviceSession(
        rbvp_session.ephemeral_private_key,
        rac,
        scheme,
    )
    pep = PEP(pdp.public_key, scheme)
    fixed_now = int(rac.body["issued_at"])
    accepted = 0
    for _ in range(30):
        request = device.make_request(
            context.resource_id,
            context.action,
            timestamp=fixed_now,
        )
        effect, access_reason = pep.verify_and_enforce(
            request,
            env.registry_versions,
            now=fixed_now,
        )
        assert effect == "limited_permit", access_reason
        accepted += 1
    assert accepted == 30

    over_limit = device.make_request(
        context.resource_id,
        context.action,
        timestamp=fixed_now,
    )
    effect, reason = pep.verify_and_enforce(
        over_limit,
        env.registry_versions,
        now=fixed_now,
    )
    assert effect == "throttle"
    assert reason == "rate_limit_exceeded"
    # 被限频的请求不能污染防重放提交状态。
    assert over_limit.request["nonce"] not in pep.used_request_nonces
    env.release_rbvp(rbvp_session.rbvp)


def test_state_sequence_blocks_signed_rollback(env) -> None:
    for scheme_name, rollback_expected in (
        ("adaptive_pop_dual", False),
        ("abl_no_state_sequence", True),
    ):
        scheme, _, session, auth = _verified(env, scheme_name)
        pdp = PDP(scheme)
        _, rac = pdp.issue_rac(auth)
        assert rac is not None
        pep = PEP(pdp.public_key, scheme)
        old_active = pdp.issue_state_notice(
            rac.body["rac_id"],
            "active",
            "old",
        )
        new_suspend = pdp.issue_state_notice(
            rac.body["rac_id"],
            "suspended",
            "new",
        )
        assert pep.apply_state_notice(new_suspend)[0]
        rollback_ok, _ = pep.apply_state_notice(old_active)
        rolled_back = (
            rollback_ok
            and pep.rac_status[rac.body["rac_id"]] == "active"
        )
        assert rolled_back is rollback_expected
        env.release_rbvp(session.rbvp)


def test_hard_revoke_latest_state_and_registry_link() -> None:
    hard_env = AnonCredsSSIEnvironment(
        attributes_per_vc=4,
        revocation_capacity=20,
        holder_count=2,
    )
    setups = {}
    for scheme_name in (
        "adaptive_pop_dual",
        "abl_no_vc_rac_link",
    ):
        scheme, context, session, auth = _verified(
            hard_env,
            scheme_name,
        )
        pdp = PDP(scheme)
        _, rac = pdp.issue_rac(auth)
        assert rac is not None
        setups[scheme_name] = (
            scheme,
            context,
            session,
            pdp,
            rac,
        )

    hard_env.hard_revoke("Sta", target_device_index=0)

    # 被撤销 Holder 在最新状态下失败。
    revoked_context = hard_env.new_context()
    revoked = hard_env.generate_rbvp(
        revoked_context,
        device_index=0,
    )
    revoked_ok, _, _ = hard_env.verify_rbvp(
        revoked.rbvp,
        revoked_context,
    )
    assert not revoked_ok

    # 未撤销对照 Holder 更新 witness 后继续通过。
    control_context = hard_env.new_context()
    control = hard_env.generate_rbvp(
        control_context,
        device_index=1,
    )
    control_ok, _, control_reason = hard_env.verify_rbvp(
        control.rbvp,
        control_context,
    )
    assert control_ok, control_reason

    for scheme_name, setup in setups.items():
        scheme, context, session, pdp, rac = setup
        request = DeviceSession(
            session.ephemeral_private_key,
            rac,
            scheme,
        ).make_request(context.resource_id, context.action)
        effect, _ = PEP(
            pdp.public_key,
            scheme,
        ).verify_and_enforce(request, hard_env.registry_versions)
        accepted = effect in {"permit", "limited_permit"}
        assert accepted is (not scheme.vc_rac_link)

    for setup in setups.values():
        hard_env.release_rbvp(setup[2].rbvp)
    hard_env.release_rbvp(revoked.rbvp)
    hard_env.release_rbvp(control.rbvp)
