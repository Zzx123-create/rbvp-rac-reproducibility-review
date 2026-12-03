"""合并四档 Docker 资源约束结果，并生成论文对比图。

先依次运行 docker-compose.yml 中的 resource-r0 至 resource-r3，随后在宿主机执行：

    python aggregate_resource_results.py --root results_docker \
        --output results_docker/resource_comparison

该脚本不制造性能数据，只汇总各容器已经产生的 raw_metrics.csv。
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


PROFILE_ORDER = ["resource_r0", "resource_r1", "resource_r2", "resource_r3"]
PROFILE_LABELS = {
    "resource_r0": "2 CPU / 1024 MB",
    "resource_r1": "1 CPU / 512 MB",
    "resource_r2": "0.5 CPU / 256 MB",
    "resource_r3": "0.25 CPU / 256 MB",
}


def _load_profile(root: Path, profile: str) -> pd.DataFrame:
    """读取一个资源档位的原始数据，并附上资源标签。"""

    folder = root / profile
    raw_path = folder / "raw_metrics.csv"
    env_path = folder / "environment.json"
    if not raw_path.is_file():
        raise FileNotFoundError(f"缺少资源实验结果：{raw_path}")
    if not env_path.is_file():
        raise FileNotFoundError(f"缺少环境记录：{env_path}")

    frame = pd.read_csv(raw_path)
    environment = json.loads(env_path.read_text(encoding="utf-8"))
    frame["resource_profile"] = profile
    frame["resource_label"] = PROFILE_LABELS[profile]
    frame["cpu_limit"] = environment.get("container_cpu_limit", "unknown")
    frame["memory_limit"] = environment.get("container_memory_limit", "unknown")
    return frame


def _successful_numeric(frame: pd.DataFrame) -> pd.DataFrame:
    """只保留成功样本并把 value 转为数值；失败样本仍保留在原始合并表。"""

    result = frame.copy()
    result["success"] = result["success"].astype(str).str.lower().eq("true")
    result["value"] = pd.to_numeric(result["value"], errors="coerce")
    return result[result["success"] & result["value"].notna()].copy()


def _mean_by_profile(frame: pd.DataFrame, metric: str) -> pd.DataFrame:
    selected = frame[frame["metric"] == metric].copy()
    if selected.empty:
        return selected
    return (
        selected.groupby(["resource_profile", "resource_label"], as_index=False)["value"]
        .agg(["mean", "std"])
        .reset_index()
    )


def _plot(combined: pd.DataFrame, output: Path) -> None:
    """绘制三类互补指标，避免只用一个指标代表全部资源敏感性。"""

    successful = _successful_numeric(combined)
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.8))

    # 组件实验可能有多个属性档位。为保证四个档位公平，固定使用最小属性档。
    components = successful[successful["suite"] == "components"].copy()
    if not components.empty:
        attrs = pd.to_numeric(components["attrs_per_vc"], errors="coerce")
        components = components[attrs == attrs.min()]
    labels = [PROFILE_LABELS[name] for name in PROFILE_ORDER]
    x = range(len(PROFILE_ORDER))
    width = 0.38
    for offset, metric, title in (
        (-width / 2, "rbvp_generation_ms", "RBVP gen."),
        (width / 2, "rbvp_verification_ms", "RBVP verify"),
    ):
        means = _mean_by_profile(components, metric).set_index("resource_profile")
        values = [float(means.loc[name, "mean"]) for name in PROFILE_ORDER]
        axes[0].bar([i + offset for i in x], values, width=width, label=title)
    axes[0].set_title("Full RBVP operations")
    axes[0].set_ylabel("Latency (ms)")
    axes[0].set_xticks(list(x), labels, rotation=18, ha="right")
    axes[0].legend()

    # 会话实验固定使用完整方案和最大访问次数。
    sessions = successful[
        (successful["suite"] == "session_baselines")
        & (successful["scheme"] == "adaptive_pop_dual")
        & (successful["metric"] == "session_total_ms")
    ].copy()
    if not sessions.empty:
        accesses = pd.to_numeric(sessions["access_count"], errors="coerce")
        sessions = sessions[accesses == accesses.max()]
    session_means = _mean_by_profile(sessions, "session_total_ms").set_index(
        "resource_profile"
    )
    axes[1].bar(
        labels,
        [float(session_means.loc[name, "mean"]) for name in PROFILE_ORDER],
    )
    axes[1].set_title("Adaptive PoP-RAC session")
    axes[1].set_ylabel("Session latency (ms)")
    axes[1].tick_params(axis="x", rotation=18)

    # 并发实验固定使用最大并发档，报告成功吞吐量。
    concurrency = successful[
        (successful["suite"] == "concurrency_rac_path")
        & (successful["metric"] == "successful_throughput_requests_per_s")
    ].copy()
    if not concurrency.empty:
        levels = pd.to_numeric(concurrency["concurrency"], errors="coerce")
        concurrency = concurrency[levels == levels.max()]
    throughput = _mean_by_profile(
        concurrency, "successful_throughput_requests_per_s"
    ).set_index("resource_profile")
    axes[2].bar(
        labels,
        [float(throughput.loc[name, "mean"]) for name in PROFILE_ORDER],
    )
    axes[2].set_title("Shared PEP RAC path")
    axes[2].set_ylabel("Successful requests/s")
    axes[2].tick_params(axis="x", rotation=18)

    fig.suptitle("Docker resource-constraint sensitivity (controlled simulation)")
    fig.tight_layout()
    fig.savefig(output / "14_resource_constraints.png", dpi=300)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate Docker resource results")
    parser.add_argument("--root", default="results_docker")
    parser.add_argument("--output", default="results_docker/resource_comparison")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)

    frames = [_load_profile(root, name) for name in PROFILE_ORDER]
    combined = pd.concat(frames, ignore_index=True)
    combined.to_csv(output / "resource_raw_combined.csv", index=False)

    successful = _successful_numeric(combined)
    summary = (
        successful.groupby(
            [
                "resource_profile",
                "resource_label",
                "suite",
                "scheme",
                "metric",
                "unit",
                "attrs_per_vc",
                "access_count",
                "concurrency",
            ],
            dropna=False,
        )["value"]
        .agg(count="count", mean="mean", std="std", median="median")
        .reset_index()
    )
    summary.to_csv(output / "resource_summary.csv", index=False)
    _plot(combined, output)
    print(f"Resource comparison written to: {output}")


if __name__ == "__main__":
    main()
