"""共享测试环境只初始化一次，缩短真实 AnonCreds 测试时间。"""

import pytest

from ssi_rac.anoncreds_system import AnonCredsSSIEnvironment


@pytest.fixture(scope="session")
def env() -> AnonCredsSSIEnvironment:
    return AnonCredsSSIEnvironment(
        attributes_per_vc=4,
        revocation_capacity=20,
        holder_count=2,
    )
