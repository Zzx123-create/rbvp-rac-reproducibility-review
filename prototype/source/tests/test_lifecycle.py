"""多 Holder 生命周期拆分与撤销索引正确性测试。"""

import pytest

from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment, VC_TYPES


def test_deferred_issuance_and_incremental_holder_indices(tmp_path) -> None:
    """基础设施可单独初始化，多批签发不能复用撤销索引。"""

    env = AnonCredsSSIEnvironment(
        attributes_per_vc=4,
        revocation_capacity=5,
        holder_count=2,
        work_dir=str(tmp_path),
        defer_issuance=True,
    )
    assert env.holder_count == 0
    assert env.devices == []
    assert env.device is None

    env.issue_holders(2)
    env.issue_holders(1)
    assert env.holder_count == 3
    assert len(env.devices) == 3
    assert env.device is env.devices[0]

    for vc_type in VC_TYPES:
        indices = [
            device.revocation_indices[vc_type]
            for device in env.devices
        ]
        assert indices == [1, 2, 3]
        assert len(indices) == len(set(indices))


def test_incremental_issuance_rejects_capacity_overflow(tmp_path) -> None:
    env = AnonCredsSSIEnvironment(
        attributes_per_vc=4,
        revocation_capacity=2,
        holder_count=1,
        work_dir=str(tmp_path),
        defer_issuance=True,
    )
    # AnonCreds 保留撤销索引 0；容量 2 只有索引 1 可供签发。
    env.issue_holders(1)
    with pytest.raises(ValueError, match="capacity"):
        env.issue_holders(1)
