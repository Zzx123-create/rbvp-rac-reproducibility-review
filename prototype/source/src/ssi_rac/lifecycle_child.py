"""在全新Python进程中测量AnonCreds生命周期成本。

主实验通过 ``python -m ssi_rac.lifecycle_child`` 调用本模块。计时从模块
导入完成后开始，因此不会把Python进程启动和依赖导入时间混入密码学初始化。
每个样本使用独立进程和临时目录，可降低原生库缓存、Python内存池以及
固定升序运行对不同Holder规模的干扰。
"""

from __future__ import annotations

import argparse
import json
import tempfile
import time

from .anoncreds_system import AnonCredsSSIEnvironment
from .extended_experiments import PeakRSSMonitor, _environment_storage


def _elapsed_ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def run_sample(
    attributes_per_vc: int,
    revocation_capacity: int,
    holder_count: int,
) -> dict[str, float | int]:
    if holder_count < 1:
        raise ValueError("holder_count must be at least 1")
    if holder_count >= revocation_capacity:
        raise ValueError(
            "holder_count must be smaller than revocation_capacity; "
            "AnonCreds reserves revocation index 0"
        )

    with tempfile.TemporaryDirectory(prefix="ssi_rac_lifecycle_") as work:
        with PeakRSSMonitor() as setup_memory:
            start = time.perf_counter_ns()
            env = AnonCredsSSIEnvironment(
                attributes_per_vc,
                revocation_capacity,
                holder_count=holder_count,
                work_dir=work,
                defer_issuance=True,
            )
            setup_ms = _elapsed_ms(start)

        with PeakRSSMonitor() as issuance_memory:
            start = time.perf_counter_ns()
            env.issue_holders(holder_count)
            issuance_ms = _elapsed_ms(start)

        sizes = _environment_storage(env)
        private_total = int(sizes["holder_private_state_bytes"])

        return {
            "holder_count": holder_count,
            "issuer_infrastructure_setup_ms": setup_ms,
            "holder_batch_issuance_ms": issuance_ms,
            "holder_mean_issuance_ms": issuance_ms / holder_count,
            "lifecycle_total_ms": setup_ms + issuance_ms,
            "setup_peak_rss_delta_bytes": setup_memory.delta_bytes,
            "issuance_peak_rss_delta_bytes": issuance_memory.delta_bytes,
            "holder_private_state_total_bytes": private_total,
            "holder_private_state_mean_bytes": private_total / holder_count,
            "public_metadata_bytes": int(sizes["public_metadata_bytes"]),
            "tails_bytes": int(sizes["tails_bytes"]),
            "working_directory_bytes": int(sizes["working_directory_bytes"]),
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attributes", type=int, required=True)
    parser.add_argument("--capacity", type=int, required=True)
    parser.add_argument("--holders", type=int, required=True)
    args = parser.parse_args()

    result = run_sample(
        args.attributes,
        args.capacity,
        args.holders,
    )
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
