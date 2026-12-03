"""统计增强版实验 CSV 并生成论文图表。

快速配置样本很少，图只用于检查流程；正式配置才适合论文。配对统计
使用 Wilcoxon 符号秩检验、Holm 多重比较校正和配对秩二列效应量。
"""

from __future__ import annotations

import argparse
import math
import os
from pathlib import Path
from typing import Iterable, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import rankdata, t as student_t, wilcoxon

from .variants import BASELINE_SCHEMES, SCHEMES


GROUP_COLUMNS = [
    "suite",
    "scheme",
    "scenario",
    "attrs_per_vc",
    "disclosed_attrs",
    "access_count",
    "concurrency",
    "revocation_capacity",
    "active_racs",
    "holder_count",
    "dependency_target_fraction",
    "network_profile",
    "cpu_limit",
    "memory_limit",
    "metric",
    "unit",
]


def _label(name: str) -> str:
    return SCHEMES[name].label if name in SCHEMES else name


def _as_bool(series: pd.Series) -> pd.Series:
    return series.astype(str).str.lower().isin(
        {"true", "1", "yes"}
    )


def summarize(raw: pd.DataFrame) -> pd.DataFrame:
    records = []
    for keys, group in raw.groupby(
        GROUP_COLUMNS,
        dropna=False,
        sort=True,
    ):
        values = pd.to_numeric(
            group["value"],
            errors="coerce",
        ).dropna()
        if values.empty:
            continue
        count = len(values)
        std = float(values.std(ddof=1)) if count > 1 else 0.0
        ci = (
            float(student_t.ppf(0.975, df=count - 1))
            * std
            / math.sqrt(count)
            if count > 1
            else 0.0
        )
        record = dict(zip(GROUP_COLUMNS, keys))
        record.update(
            count=count,
            mean=float(values.mean()),
            std=std,
            median=float(values.median()),
            p95=float(values.quantile(0.95)),
            p99=float(values.quantile(0.99)),
            minimum=float(values.min()),
            maximum=float(values.max()),
            ci95_half_width=ci,
        )
        records.append(record)
    return pd.DataFrame(records)


def _holm_adjust(p_values: List[float]) -> List[float]:
    if not p_values:
        return []
    order = np.argsort(p_values)
    adjusted = np.zeros(len(p_values), dtype=float)
    running = 0.0
    m = len(p_values)
    for rank, index in enumerate(order):
        value = min(1.0, (m - rank) * p_values[index])
        running = max(running, value)
        adjusted[index] = running
    return adjusted.tolist()


def _rank_biserial(differences: np.ndarray) -> float:
    nonzero = differences[differences != 0]
    if len(nonzero) == 0:
        return 0.0
    ranks = rankdata(np.abs(nonzero))
    positive = float(ranks[nonzero > 0].sum())
    negative = float(ranks[nonzero < 0].sum())
    total = positive + negative
    return (positive - negative) / total if total else 0.0


def pairwise_statistics(raw: pd.DataFrame) -> pd.DataFrame:
    """对会话基线中的 P 与 B1/B2/B3 做配对比较。"""

    rows = []
    subset = raw[
        (raw["suite"] == "session_baselines")
        & (
            raw["metric"].isin(
                [
                    "session_total_ms",
                    "endpoint_communication_bytes",
                ]
            )
        )
    ].copy()
    if subset.empty:
        return pd.DataFrame()

    proposed = "adaptive_pop_dual"
    for metric in subset["metric"].unique():
        metric_frame = subset[subset["metric"] == metric]
        for attrs_per_vc in sorted(
            metric_frame["attrs_per_vc"].unique()
        ):
            attrs_frame = metric_frame[
                metric_frame["attrs_per_vc"] == attrs_per_vc
            ]
            for access_count in sorted(
                attrs_frame["access_count"].unique()
            ):
                current = attrs_frame[
                    attrs_frame["access_count"] == access_count
                ]
                for baseline in (
                    "full_rbvp_each_access",
                    "bearer_fixed",
                    "pop_fixed",
                ):
                    pair_keys = [
                        "attrs_per_vc",
                        "access_count",
                        "repetition",
                    ]
                    left = current[
                        current["scheme"] == proposed
                    ][pair_keys + ["value"]].rename(
                        columns={"value": "proposed"}
                    )
                    right = current[
                        current["scheme"] == baseline
                    ][pair_keys + ["value"]].rename(
                        columns={"value": "baseline"}
                    )
                    paired = left.merge(
                        right,
                        on=pair_keys,
                        validate="one_to_one",
                    )
                    if len(paired) < 2:
                        continue
                    differences = (
                        paired["proposed"].to_numpy(dtype=float)
                        - paired["baseline"].to_numpy(dtype=float)
                    )
                    try:
                        statistic, p_value = wilcoxon(
                            differences,
                            zero_method="wilcox",
                            alternative="two-sided",
                        )
                    except ValueError:
                        statistic, p_value = 0.0, 1.0
                    rows.append(
                        {
                            "metric": metric,
                            "attrs_per_vc": int(attrs_per_vc),
                            "access_count": int(access_count),
                            "proposed": proposed,
                            "baseline": baseline,
                            "n": len(paired),
                            "wilcoxon_statistic": float(statistic),
                            "p_value": float(p_value),
                            "rank_biserial": _rank_biserial(
                                differences
                            ),
                            "mean_difference": float(
                                differences.mean()
                            ),
                        }
                    )

    if not rows:
        return pd.DataFrame()
    result = pd.DataFrame(rows)
    result["p_holm"] = _holm_adjust(
        result["p_value"].tolist()
    )
    return result


def _save(fig, output_dir: str, name: str) -> None:
    fig.tight_layout()
    fig.savefig(
        os.path.join(output_dir, name),
        dpi=300,
        bbox_inches="tight",
    )
    plt.close(fig)


def plot_lifecycle(summary: pd.DataFrame, output_dir: str) -> None:
    """绘制冷初始化/签发时延以及设备侧存储占用。"""

    frame = summary[summary["suite"] == "lifecycle_real_crypto"].copy()
    if frame.empty:
        return
    frame["holder_count"] = pd.to_numeric(
        frame["holder_count"],
        errors="coerce",
    )
    frame = frame.dropna(subset=["holder_count"])
    frame = frame[frame["holder_count"] > 0]
    if frame.empty:
        return

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    latency_metrics = (
        (
            "issuer_infrastructure_setup_ms",
            "Issuer infrastructure setup",
        ),
        ("holder_batch_issuance_ms", "Holder batch issuance"),
        ("holder_mean_issuance_ms", "Mean issuance per holder"),
    )
    for metric, label in latency_metrics:
        group = frame[frame["metric"] == metric].sort_values(
            "holder_count"
        )
        if group.empty:
            continue
        axes[0].errorbar(
            group["holder_count"],
            group["mean"],
            yerr=group["ci95_half_width"],
            marker="o",
            capsize=4,
            label=label,
        )
    axes[0].set_xlabel("Issued holders")
    axes[0].set_ylabel("Latency (ms)")
    axes[0].set_title("Issuer setup and holder issuance")
    if axes[0].lines:
        axes[0].legend(fontsize=8)

    storage_metrics = (
        ("holder_private_state_total_bytes", "Total private state"),
        ("holder_private_state_mean_bytes", "Mean per holder"),
    )
    for metric, label in storage_metrics:
        group = frame[frame["metric"] == metric].sort_values(
            "holder_count"
        )
        if group.empty:
            continue
        axes[1].errorbar(
            group["holder_count"],
            group["mean"] / 1024.0,
            yerr=group["ci95_half_width"] / 1024.0,
            marker="o",
            capsize=4,
            label=label,
        )
    axes[1].set_xlabel("Issued holders")
    axes[1].set_ylabel("Holder private state (KiB)")
    axes[1].set_title("Holder private-state storage")
    if axes[1].lines:
        axes[1].legend(fontsize=8)
    holder_counts = sorted(frame["holder_count"].unique())
    for axis in axes:
        axis.set_xticks(holder_counts)
    _save(fig, output_dir, "00_lifecycle_and_storage.png")


def plot_risk_control_loop(summary: pd.DataFrame, output_dir: str) -> None:
    """绘制风险输入驱动的真实签名通知闭环。"""

    frame = summary[
        summary["suite"] == "risk_control_loop_real_path"
    ].copy()
    if frame.empty:
        return
    latency = frame[
        frame["metric"] == "signed_notice_to_next_gate_mean_ms"
    ]
    notices = frame[frame["metric"] == "signed_notices"]
    scenarios = sorted(set(latency["scenario"]) | set(notices["scenario"]))
    if not scenarios:
        return
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    left = latency.set_index("scenario").reindex(scenarios)
    right = notices.set_index("scenario").reindex(scenarios)
    axes[0].bar(
        scenarios,
        left["mean"],
        yerr=left["ci95_half_width"],
        capsize=4,
    )
    axes[0].set_ylabel("Signed notice to next gate (ms)")
    axes[0].set_title("Actual PDP→PEP control path")
    axes[1].bar(
        scenarios,
        right["mean"],
        yerr=right["ci95_half_width"],
        capsize=4,
    )
    axes[1].set_ylabel("Signed notices per trajectory")
    trace_driven = any(str(item).startswith("ton_iot_") for item in scenarios)
    axes[1].set_title(
        "State changes under ToN_IoT trace injection"
        if trace_driven
        else "State changes under synthetic risk input"
    )
    for axis in axes:
        axis.tick_params(axis="x", rotation=20)
    _save(fig, output_dir, "06b_risk_control_loop.png")


def plot_full_auth_concurrency(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    """绘制包含RBVP生成和验证的完整认证并发结果。"""

    frame = summary[
        summary["suite"] == "full_auth_concurrency_real_crypto"
    ].copy()
    if frame.empty:
        return
    throughput = frame[
        frame["metric"] == "full_auth_throughput_per_s"
    ].sort_values("concurrency")
    p95 = frame[
        frame["metric"] == "full_auth_p95_latency_ms"
    ].sort_values("concurrency")
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    axes[0].errorbar(
        throughput["concurrency"],
        throughput["mean"],
        yerr=throughput["ci95_half_width"],
        marker="o",
        capsize=4,
    )
    axes[0].set_xlabel("Concurrent holders")
    axes[0].set_ylabel("Full authentications/s")
    axes[0].set_title("RBVP generation + verification throughput")
    axes[1].errorbar(
        p95["concurrency"],
        p95["mean"],
        yerr=p95["ci95_half_width"],
        marker="o",
        capsize=4,
    )
    axes[1].set_xlabel("Concurrent holders")
    axes[1].set_ylabel("P95 latency (ms)")
    axes[1].set_title("Full authentication tail latency")
    _save(fig, output_dir, "09b_full_auth_concurrency.png")


def plot_components(summary: pd.DataFrame, output_dir: str) -> None:
    component_rows = summary[
        (summary["suite"] == "components")
        & (
            summary["metric"].isin(
                [
                    "rbvp_generation_ms",
                    "rbvp_verification_ms",
                    "rac_issue_ms",
                    "rac_request_generation_ms",
                    "rac_verification_ms",
                ]
            )
        )
    ]
    if component_rows.empty:
        return
    frame = component_rows[
        component_rows["attrs_per_vc"]
        == component_rows["attrs_per_vc"].min()
    ]
    order = [
        "rbvp_generation_ms",
        "rbvp_verification_ms",
        "rac_issue_ms",
        "rac_request_generation_ms",
        "rac_verification_ms",
    ]
    labels = [
        "RBVP gen.",
        "RBVP verify",
        "RAC issue",
        "Request gen.",
        "RAC verify",
    ]
    ordered = frame.set_index("metric").reindex(order)
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
    heavy = axes[0].bar(
        labels[:2],
        ordered.iloc[:2]["mean"],
        yerr=ordered.iloc[:2]["ci95_half_width"],
        capsize=4,
    )
    axes[0].set_ylabel("Latency (ms)")
    axes[0].set_title("AnonCreds RBVP operations")
    axes[0].bar_label(heavy, fmt="%.2f")
    light = axes[1].bar(
        labels[2:],
        ordered.iloc[2:]["mean"],
        yerr=ordered.iloc[2:]["ci95_half_width"],
        capsize=4,
    )
    axes[1].set_ylabel("Latency (ms)")
    axes[1].set_title("Lightweight RAC operations")
    axes[1].bar_label(light, fmt="%.3f")
    axes[1].tick_params(axis="x", rotation=12)
    _save(fig, output_dir, "01_component_latency.png")


def plot_attribute_scaling(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    frame = summary[
        (summary["suite"] == "components")
        & (
            summary["metric"].isin(
                ["rbvp_generation_ms", "rbvp_verification_ms"]
            )
        )
    ]
    if frame.empty or frame["attrs_per_vc"].nunique() < 2:
        return
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    for metric, label in (
        ("rbvp_generation_ms", "RBVP generation"),
        ("rbvp_verification_ms", "RBVP verification"),
    ):
        group = frame[frame["metric"] == metric].sort_values(
            "attrs_per_vc"
        )
        ax.errorbar(
            group["attrs_per_vc"] * 3,
            group["mean"],
            yerr=group["ci95_half_width"],
            marker="o",
            capsize=3,
            label=label,
        )
    ax.set_xlabel("Total attributes across three VCs")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("RBVP attribute scaling")
    ax.legend()
    _save(fig, output_dir, "02_attribute_scaling.png")


def _validated_session_baseline_frame(
    summary: pd.DataFrame,
    metric: str,
) -> pd.DataFrame:
    frame = summary[
        (summary["suite"] == "session_baselines")
        & (summary["metric"] == metric)
    ].copy()
    if frame.empty:
        return frame

    expected_schemes = tuple(BASELINE_SCHEMES)
    observed_schemes = set(frame["scheme"].astype(str))
    missing_schemes = [
        scheme
        for scheme in expected_schemes
        if scheme not in observed_schemes
    ]
    unexpected_schemes = sorted(
        observed_schemes - set(expected_schemes)
    )
    if missing_schemes or unexpected_schemes:
        raise ValueError(
            f"{metric} requires exactly the four baseline schemes; "
            f"missing={missing_schemes}, "
            f"unexpected={unexpected_schemes}"
        )

    access_counts = pd.to_numeric(
        frame["access_count"],
        errors="coerce",
    )
    finite = np.isfinite(access_counts.to_numpy(dtype=float))
    if (
        access_counts.isna().any()
        or not finite.all()
        or (access_counts <= 0).any()
        or (access_counts % 1 != 0).any()
    ):
        raise ValueError(
            f"{metric} contains invalid session access-count values"
        )
    frame["access_count"] = access_counts.astype(int)

    duplicate_mask = frame.duplicated(
        subset=["scheme", "access_count"],
        keep=False,
    )
    if duplicate_mask.any():
        duplicates = (
            frame.loc[
                duplicate_mask,
                ["scheme", "access_count"],
            ]
            .drop_duplicates()
            .to_dict("records")
        )
        raise ValueError(
            f"{metric} has duplicate scheme/access-count rows: "
            f"{duplicates}"
        )

    x_values = tuple(sorted(frame["access_count"].unique()))
    expected_grid = {
        (scheme, access_count)
        for scheme in expected_schemes
        for access_count in x_values
    }
    observed_grid = set(
        frame[["scheme", "access_count"]].itertuples(
            index=False,
            name=None,
        )
    )
    missing_grid = sorted(expected_grid - observed_grid)
    if missing_grid:
        raise ValueError(
            f"{metric} has an incomplete scheme/access-count grid; "
            f"missing={missing_grid}"
        )

    scheme_order = {
        scheme: index for index, scheme in enumerate(expected_schemes)
    }
    frame["_scheme_order"] = frame["scheme"].map(scheme_order)
    return (
        frame.sort_values(["_scheme_order", "access_count"])
        .drop(columns="_scheme_order")
        .reset_index(drop=True)
    )


def _plot_session_baseline_panels(
    summary: pd.DataFrame,
    metric: str,
    output_dir: str,
    filename: str,
    ylabel: str,
    title: str,
) -> None:
    frame = _validated_session_baseline_frame(summary, metric)
    if frame.empty:
        return

    token_schemes = tuple(
        scheme
        for scheme in BASELINE_SCHEMES
        if SCHEMES[scheme].uses_token
    )
    export_frame = frame.copy()
    export_frame["scheme_label"] = export_frame["scheme"].map(_label)
    export_frame["included_in_token_zoom"] = export_frame[
        "scheme"
    ].isin(token_schemes)
    leading_columns = [
        "scheme",
        "scheme_label",
        "access_count",
        "included_in_token_zoom",
    ]
    export_frame = export_frame[
        leading_columns
        + [
            column
            for column in export_frame.columns
            if column not in leading_columns
        ]
    ]
    data_filename = f"{Path(filename).stem}_data.csv"
    export_frame.to_csv(
        os.path.join(output_dir, data_filename),
        index=False,
        encoding="utf-8-sig",
    )

    fig, axes = plt.subplots(
        1,
        2,
        figsize=(13, 5.2),
        sharex=True,
    )
    # 旧图看似只有两条线，并非数据缺失，而是三种 token 方案数值非常
    # 接近且使用同一线型/标记，最后绘制的曲线遮住了前两条。这里为四种
    # 方案固定不同的颜色、线型和标记，并把完整方案放在最上层绘制。
    styles = {
        "full_rbvp_each_access": {
            "color": "#2ca02c",
            "linestyle": "-",
            "marker": "o",
            "zorder": 1,
        },
        "bearer_fixed": {
            "color": "#ff7f0e",
            "linestyle": "--",
            "marker": "s",
            "zorder": 2,
        },
        "pop_fixed": {
            "color": "#d62728",
            "linestyle": "-.",
            "marker": "^",
            "zorder": 3,
        },
        "adaptive_pop_dual": {
            "color": "#1f77b4",
            "linestyle": ":",
            "marker": "D",
            "zorder": 4,
        },
    }
    panels = (
        (axes[0], tuple(BASELINE_SCHEMES), "All four schemes"),
        (axes[1], token_schemes, "Token schemes (zoomed scale)"),
    )
    x_values = sorted(frame["access_count"].unique())
    for axis, schemes, panel_title in panels:
        for scheme in schemes:
            group = frame[frame["scheme"] == scheme]
            axis.errorbar(
                group["access_count"],
                group["mean"],
                yerr=group["ci95_half_width"],
                capsize=3,
                linewidth=1.8,
                markersize=5,
                label=_label(scheme),
                **styles[scheme],
            )
        axis.set_xlabel("Total accesses per session")
        axis.set_ylabel(ylabel)
        axis.set_title(panel_title)
        axis.set_xticks(x_values)
        axis.legend(fontsize=8)
    axes[0].set_ylim(bottom=0)
    zoom = frame[frame["scheme"].isin(token_schemes)]
    lower = (zoom["mean"] - zoom["ci95_half_width"]).min()
    upper = (zoom["mean"] + zoom["ci95_half_width"]).max()
    if pd.notna(lower) and pd.notna(upper):
        span = max(float(upper - lower), 1e-9)
        padding = max(span * 0.10, abs(float(upper)) * 0.002)
        axes[1].set_ylim(
            max(0.0, float(lower) - padding),
            float(upper) + padding,
        )
    fig.suptitle(title)
    _save(fig, output_dir, filename)


def _plot_scheme_lines(
    summary: pd.DataFrame,
    suite: str,
    metric: str,
    output_dir: str,
    filename: str,
    ylabel: str,
    title: str,
) -> None:
    frame = summary[
        (summary["suite"] == suite)
        & (summary["metric"] == metric)
    ]
    if frame.empty:
        return
    fig, ax = plt.subplots(figsize=(9, 5.4))
    for scheme, group in frame.groupby("scheme"):
        group = group.sort_values("access_count")
        ax.errorbar(
            group["access_count"],
            group["mean"],
            yerr=group["ci95_half_width"],
            marker="o",
            capsize=3,
            label=_label(scheme),
        )
    ax.set_xlabel("Total accesses per session")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend(fontsize=8)
    _save(fig, output_dir, filename)


def plot_sessions(summary: pd.DataFrame, output_dir: str) -> None:
    _plot_session_baseline_panels(
        summary,
        "session_total_ms",
        output_dir,
        "03_baseline_session_latency.png",
        "Processing latency (ms)",
        "Fair session baseline comparison",
    )
    _plot_session_baseline_panels(
        summary,
        "endpoint_communication_bytes",
        output_dir,
        "04_baseline_communication.png",
        "Endpoint communication (bytes)",
        "Session communication comparison",
    )
    _plot_scheme_lines(
        summary,
        "ablation_performance",
        "session_total_ms",
        output_dir,
        "05_ablation_latency.png",
        "Processing latency (ms)",
        "Ablation performance",
    )


def plot_risk(
    risk: pd.DataFrame,
    output_dir: str,
) -> None:
    if risk.empty:
        return
    scenarios = set(risk["scenario"])
    scenario = next(
        (
            candidate
            for candidate in ("ddos", "password", "scanning", "attack_recovery")
            if candidate in scenarios
        ),
        risk["scenario"].iloc[0],
    )
    seed = risk[risk["scenario"] == scenario]["seed"].min()
    frame = risk[
        (risk["scenario"] == scenario)
        & (risk["seed"] == seed)
    ]
    fig, axes = plt.subplots(2, 1, figsize=(8.2, 4.9), sharex=True)
    proposed = frame[
        frame["scheme"] == "adaptive_pop_dual"
    ].sort_values("window")
    trace_driven = (
        "data_source" in proposed.columns
        and not proposed.empty
        and proposed["data_source"].iloc[0] != "synthetic"
    )
    if not proposed.empty:
        if trace_driven and "attack_fraction" in proposed.columns:
            axes[0].fill_between(
                proposed["window"],
                0.0,
                1.0,
                where=pd.to_numeric(
                    proposed["attack_fraction"], errors="coerce"
                ).fillna(0.0) > 0.0,
                color="#f4a6a6",
                alpha=0.22,
                step="mid",
                label="Injected attack-flow interval",
            )
        axes[0].plot(
            proposed["window"],
            proposed["raw_score_bp"] / 10000.0,
            color="#7f8c8d",
            linewidth=0.9,
            alpha=0.8,
            label="Window risk",
        )
        axes[0].plot(
            proposed["window"],
            proposed["smoothed_score_bp"] / 10000.0,
            color="#1769aa",
            linewidth=1.8,
            label="Smoothed risk",
        )
        for threshold, name in (
            (0.3, "medium"),
            (0.6, "high"),
            (0.8, "critical"),
        ):
            axes[0].axhline(
                threshold,
                linestyle=":" if name != "high" else "--",
                linewidth=0.8,
                color={
                    "medium": "#e09f3e",
                    "high": "#d1495b",
                    "critical": "#8f2d56",
                }[name],
                label=f"{name} threshold",
            )
    axes[0].set_ylabel("Risk score")
    axes[0].set_ylim(0.0, 1.02)
    axes[0].set_title(
        f"ToN_IoT trace-driven risk response: {scenario}"
        if trace_driven
        else f"Synthetic risk trajectory: {scenario}"
    )
    axes[0].legend(ncol=3, fontsize=7, loc="upper right")

    for scheme in ("pop_fixed", "adaptive_pop_dual"):
        group = frame[frame["scheme"] == scheme].sort_values(
            "window"
        )
        if not group.empty:
            axes[1].plot(
                group["window"],
                group["ttl_s"],
                label=_label(scheme),
                linewidth=1.7,
            )
    if not proposed.empty:
        state_y = {
            "active": 1.5,
            "restricted": 1.5,
            "suspended": 1.5,
            "denied": 1.5,
        }
        state_color = {
            "active": "#2a9d8f",
            "restricted": "#e9c46a",
            "suspended": "#e76f51",
            "denied": "#9b2226",
        }
        for state in ("active", "restricted", "suspended", "denied"):
            subset = proposed[proposed["state"] == state]
            if not subset.empty:
                axes[1].scatter(
                    subset["window"],
                    [state_y[state]] * len(subset),
                    marker="s",
                    s=12,
                    color=state_color[state],
                    label=f"state: {state}",
                    zorder=4,
                )
    axes[1].set_xlabel("Logical 1-s monitoring window")
    axes[1].set_ylabel("Effective TTL (s)")
    axes[1].set_ylim(0.0, 63.0)
    axes[1].set_title("RAC lifetime and enforcement state")
    axes[1].legend(fontsize=7, ncol=3, loc="upper right")
    for axis in axes:
        axis.grid(alpha=0.18, linewidth=0.6)
    _save(fig, output_dir, "06_risk_and_ttl_timeline.png")

    # A low-height companion figure is intended for the half-page paper
    # subsection. It retains the attack interval, smoothed risk, enforcement
    # state and TTL comparison without repeating the full diagnostic detail.
    if not proposed.empty:
        compact, risk_axis = plt.subplots(figsize=(8.2, 2.35))
        if trace_driven and "attack_fraction" in proposed.columns:
            risk_axis.fill_between(
                proposed["window"],
                0.0,
                1.0,
                where=pd.to_numeric(
                    proposed["attack_fraction"], errors="coerce"
                ).fillna(0.0) > 0.0,
                color="#f4a6a6",
                alpha=0.22,
                step="mid",
                label="Injected attack flows",
            )
        risk_axis.plot(
            proposed["window"],
            proposed["smoothed_score_bp"] / 10000.0,
            color="#1769aa",
            linewidth=1.8,
            label="Smoothed risk",
        )
        risk_axis.axhline(
            0.3,
            color="#e09f3e",
            linestyle=":",
            linewidth=0.9,
            label="Restriction threshold",
        )
        restricted = proposed[proposed["state"] != "active"]
        if not restricted.empty:
            risk_axis.scatter(
                restricted["window"],
                [0.025] * len(restricted),
                marker="s",
                s=10,
                color="#e9c46a",
                label="Controlled state",
                zorder=4,
            )
        risk_axis.set_xlabel("Logical 1-s monitoring window")
        risk_axis.set_ylabel("Risk score")
        risk_axis.set_ylim(0.0, 1.0)
        risk_axis.grid(alpha=0.16, linewidth=0.6)

        ttl_axis = risk_axis.twinx()
        fixed = frame[frame["scheme"] == "pop_fixed"].sort_values("window")
        if not fixed.empty:
            ttl_axis.plot(
                fixed["window"],
                fixed["ttl_s"],
                color="#6c757d",
                linewidth=1.0,
                linestyle="--",
                label="Fixed TTL",
            )
        ttl_axis.plot(
            proposed["window"],
            proposed["ttl_s"],
            color="#f57c00",
            linewidth=1.5,
            label="Adaptive TTL",
        )
        ttl_axis.set_ylabel("TTL (s)")
        ttl_axis.set_ylim(0.0, 63.0)
        handles_a, labels_a = risk_axis.get_legend_handles_labels()
        handles_b, labels_b = ttl_axis.get_legend_handles_labels()
        risk_axis.legend(
            handles_a + handles_b,
            labels_a + labels_b,
            ncol=3,
            fontsize=6.2,
            loc="upper right",
        )
        risk_axis.set_title(
            f"ToN_IoT trace injection: {scenario}",
            fontsize=10,
        )
        _save(compact, output_dir, "06c_risk_half_page.png")


def plot_exposure(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    frame = summary[
        (summary["suite"] == "exposure_simulation")
        & (summary["metric"] == "exposure_bound_ms")
    ]
    if frame.empty:
        return
    frame = frame.copy()
    parsed = frame["scenario"].str.extract(
        r"issued_(\d+)_event_(\d+)_(delivered|partition)"
    )
    frame["initial_score_bp"] = pd.to_numeric(
        parsed[0],
        errors="coerce",
    )
    frame["delivery"] = parsed[2]
    frame = frame.dropna(subset=["initial_score_bp", "delivery"])
    if frame.empty:
        return
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8), sharey=True)
    for delivery, ax in zip(("delivered", "partition"), axes):
        current = frame[frame["delivery"] == delivery]
        for scheme, group in current.groupby("scheme"):
            group = group.sort_values("initial_score_bp")
            ax.plot(
                group["initial_score_bp"] / 10000.0,
                group["mean"],
                marker="o",
                label=_label(scheme),
            )
        ax.set_xlabel("Risk at RAC issuance")
        ax.set_title(
            "State notice delivered"
            if delivery == "delivered"
            else "Notification partition"
        )
    axes[0].set_ylabel("Modeled exposure bound (ms)")
    axes[1].legend(fontsize=7)
    _save(fig, output_dir, "07_exposure_window.png")


def plot_network(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    frame = summary[
        (summary["suite"] == "network_model")
        & (summary["metric"] == "modeled_end_to_end_ms")
    ]
    if frame.empty:
        return
    # 正式实验同时保存多个会话访问次数。主图选取最大 N，避免
    # pivot_table 把不同 N 的结果静默取平均而失去物理含义。
    frame = frame.copy()
    frame["access_count"] = pd.to_numeric(
        frame["access_count"], errors="coerce"
    )
    target_access_count = int(frame["access_count"].max())
    frame = frame[frame["access_count"] == target_access_count]
    pivot = frame.pivot_table(
        index="network_profile",
        columns="scheme",
        values="mean",
        aggfunc="first",
    )
    pivot = pivot.rename(columns={name: _label(name) for name in pivot})
    ax = pivot.plot(kind="bar", figsize=(10, 5.5))
    ax.set_ylabel("Modeled end-to-end latency (ms)")
    ax.set_title(
        f"Parameterized network sensitivity (N={target_access_count})"
    )
    ax.tick_params(axis="x", rotation=0)
    ax.legend(fontsize=8)
    fig = ax.get_figure()
    _save(fig, output_dir, "08_network_sensitivity.png")


def plot_concurrency(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    frame = summary[summary["suite"] == "concurrency_rac_path"]
    if frame.empty:
        return
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.6))
    for metric, ax, label in (
        (
            "successful_throughput_requests_per_s",
            axes[0],
            "Throughput (requests/s)",
        ),
        (
            "p95_request_latency_ms",
            axes[1],
            "P95 latency (ms)",
        ),
    ):
        group = frame[frame["metric"] == metric].sort_values(
            "concurrency"
        )
        ax.errorbar(
            group["concurrency"],
            group["mean"],
            yerr=group["ci95_half_width"],
            marker="o",
            capsize=3,
        )
        ax.set_xlabel("Concurrent RAC sessions")
        ax.set_ylabel(label)
    axes[0].set_title("Shared PEP throughput")
    axes[1].set_title("Shared PEP tail latency")
    _save(fig, output_dir, "09_concurrency.png")


def plot_dependency(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    frame = summary[
        (summary["suite"] == "dependency_scale")
        & (
            summary["metric"].isin(
                [
                    "registry_cascade_notice_ms",
                    "conservative_collateral_reauth",
                ]
            )
        )
    ]
    if frame.empty:
        return
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.6))
    for metric, ax, ylabel in (
        (
            "registry_cascade_notice_ms",
            axes[0],
            "Cascade notice time (ms)",
        ),
        (
            "conservative_collateral_reauth",
            axes[1],
            "Collateral reauth sessions",
        ),
    ):
        metric_frame = frame[frame["metric"] == metric]
        for fraction, group in metric_frame.groupby(
            "dependency_target_fraction"
        ):
            group = group.sort_values("active_racs")
            ax.plot(
                group["active_racs"],
                group["mean"],
                marker="o",
                label=f"target={float(fraction):.0%}",
            )
        ax.set_xlabel("Active RAC index size")
        ax.set_ylabel(ylabel)
    axes[0].set_title("Registry-level linkage cost")
    axes[1].set_title("Privacy-preserving conservatism")
    axes[0].legend(fontsize=7)
    axes[1].legend(fontsize=7)
    _save(fig, output_dir, "10_dependency_scale.png")


def plot_hard_revocation(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    frame = summary[
        (summary["suite"] == "hard_revocation")
        & (
            summary["metric"].str.endswith(
                "_local_total_with_cascade_ms"
            )
        )
    ]
    if frame.empty:
        return
    frame = frame.copy()
    frame["vc_type"] = frame["metric"].str.split("_").str[0]
    fig, ax = plt.subplots(figsize=(7, 4.8))
    bars = ax.bar(
        frame["vc_type"],
        frame["mean"],
        yerr=frame["ci95_half_width"],
        capsize=4,
    )
    ax.set_ylabel("Local aggregate latency (ms)")
    ax.set_title(
        "Two-holder local update plus registry-version cascade"
    )
    ax.bar_label(bars, fmt="%.3f")
    _save(fig, output_dir, "12_hard_revocation.png")


def plot_soft_revocation(
    summary: pd.DataFrame,
    output_dir: str,
) -> None:
    """绘制签名软撤销的本地真实处理时延。"""

    metrics = [
        "soft_notice_issue_ms",
        "soft_notice_apply_ms",
        "soft_enforcement_check_ms",
        "soft_local_end_to_end_ms",
    ]
    labels = [
        "Notice sign",
        "Verify/apply",
        "Next gate",
        "Local end-to-end",
    ]
    frame = summary[
        (summary["suite"] == "soft_revocation")
        & (summary["metric"].isin(metrics))
    ].copy()
    if frame.empty:
        return
    frame = frame.set_index("metric").reindex(metrics)
    fig, ax = plt.subplots(figsize=(8, 4.8))
    bars = ax.bar(
        labels,
        frame["mean"],
        yerr=frame["ci95_half_width"],
        capsize=4,
    )
    ax.set_ylabel("Local processing latency (ms)")
    ax.set_title("Signed RAC soft-revocation path")
    ax.bar_label(bars, fmt="%.3f")
    _save(fig, output_dir, "11_soft_revocation.png")


def attack_summary_and_plot(
    attacks: pd.DataFrame,
    output_dir: str,
) -> pd.DataFrame:
    if attacks.empty:
        return pd.DataFrame()
    for column in ("accepted", "expected_accepted", "pass"):
        attacks[column] = attacks[column].astype(str).str.lower().map(
            {"true": 1.0, "false": 0.0, "1": 1.0, "0": 0.0}
        )
    summary = (
        attacks.groupby(["scheme", "attack"], dropna=False)
        .agg(
            repetitions=("accepted", "size"),
            acceptance_rate=("accepted", "mean"),
            expected_acceptance=("expected_accepted", "mean"),
            pass_rate=("pass", "mean"),
        )
        .reset_index()
    )
    summary.to_csv(
        os.path.join(output_dir, "attack_summary.csv"),
        index=False,
        encoding="utf-8-sig",
    )

    pivot = summary.pivot(
        index="attack",
        columns="scheme",
        values="acceptance_rate",
    )
    fig, ax = plt.subplots(
        figsize=(max(8, len(pivot.columns) * 1.2), 7)
    )
    heatmap_values = np.ma.masked_invalid(
        pivot.to_numpy(dtype=float)
    )
    heatmap_cmap = plt.get_cmap("RdYlGn_r").copy()
    heatmap_cmap.set_bad(color="#bdbdbd")
    image = ax.imshow(
        heatmap_values,
        cmap=heatmap_cmap,
        vmin=0,
        vmax=1,
        aspect="auto",
    )
    ax.set_xticks(range(len(pivot.columns)))
    ax.set_xticklabels(
        [_label(name) for name in pivot.columns],
        rotation=35,
        ha="right",
        fontsize=8,
    )
    ax.set_yticks(range(len(pivot.index)))
    ax.set_yticklabels(pivot.index, fontsize=8)
    for row in range(len(pivot.index)):
        for col in range(len(pivot.columns)):
            value = pivot.iloc[row, col]
            text = "N/A" if pd.isna(value) else f"{value:.2f}"
            ax.text(col, row, text, ha="center", va="center", fontsize=7)
    ax.set_title("Attack acceptance rate (lower is safer; ablation vulnerabilities expected)")
    fig.colorbar(image, ax=ax, label="Acceptance rate")
    _save(fig, output_dir, "13_attack_acceptance_matrix.png")
    return summary


def write_notes(output_dir: str) -> None:
    text = """结果使用说明
============

1. summary.csv 包含 count、mean、std、median、P95、P99 和 95% CI。
2. pairwise_statistics.csv 是正式配置下的 Wilcoxon、Holm 校正和效应量。
3. attack_summary.csv 中消融组的预期漏洞可能有高接受率，这不是程序失败；
   应结合 expected_acceptance 和 pass_rate 解读。
4. risk_timeline.csv 使用 ToN_IoT 真实流记录的受控逻辑窗口注入；注入
   顺序和一秒窗口不是现场时间。网络和暴露窗口仍为参数化仿真。
5. concurrency_rac_path 只测共享 PEP 的 RAC 在线路径，不含每台设备首次
   AnonCreds 证明。
6. revocation_capacity 是注册表最大容量，不等于预填充了同等数量凭证。
7. 注册表级 VC-RAC 联动可能使同注册表的未撤销会话一起重认证；这是
   保持标准 AnonCreds 撤销索引隐藏性的保守代价。
8. lifecycle_real_crypto 在独立子进程中先创建三类公共基础设施，再批量
   签发 Holder，分别记录固定初始化、批量签发、单 Holder 均摊成本和存储。
   AnonCreds 保留撤销索引 0，因此容量 C 最多签发 C-1 个 Holder。
9. risk_control_loop_real_path 使用 ToN_IoT 受控轨迹注入；通知签名、PEP
   验签、状态落地和下一请求门控均执行真实协议代码。
10. full_auth_concurrency_real_crypto 使用每Holder独立环境，测量完整RBVP
     生成和验证；与只测RAC门控的concurrency_rac_path必须分开解读。
11. 会话基线图左侧保留四方案完整量程，右侧只放大三种 token 方案；
    两个子图来自同一批原始数据，并另存 *_data.csv 供逐点审计。
12. 网络主图展示配置中的最大访问次数 N；其他 N 的结果仍保留在
    raw_metrics.csv 和 summary.csv 中，不做静默平均。
"""
    with open(
        os.path.join(output_dir, "RESULTS_README.txt"),
        "w",
        encoding="utf-8",
    ) as handle:
        handle.write(text)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze the enhanced SSI-RAC results"
    )
    parser.add_argument(
        "--input",
        default="results_quick/raw_metrics.csv",
    )
    parser.add_argument(
        "--output",
        default="results_quick",
    )
    parser.add_argument(
        "--attacks",
        default=None,
    )
    parser.add_argument(
        "--risk",
        default=None,
    )
    args = parser.parse_args()
    Path(args.output).mkdir(parents=True, exist_ok=True)

    raw = pd.read_csv(args.input, keep_default_na=False)
    # 允许用 v4.1 分析器重画旧版 CSV。新增的分组维度在旧结果中不存在，
    # 用中性值补齐即可；这不会改变旧样本的 value 或任何原始测量。
    compatibility_defaults = {
        "holder_count": 0,
        "dependency_target_fraction": 0.0,
    }
    for column, default in compatibility_defaults.items():
        if column not in raw.columns:
            raw[column] = default
    success_mask = _as_bool(raw["success"])
    successful_raw = raw[success_mask].copy()
    failure_summary = (
        raw.assign(_success=success_mask.astype(int))
        .groupby(
            ["suite", "scheme", "metric"],
            dropna=False,
        )
        .agg(
            total=("value", "size"),
            successful=("_success", "sum"),
        )
        .reset_index()
    )
    failure_summary["failures"] = (
        failure_summary["total"] - failure_summary["successful"]
    )
    failure_summary["failure_rate"] = (
        failure_summary["failures"] / failure_summary["total"]
    )
    failure_summary.to_csv(
        os.path.join(args.output, "failure_summary.csv"),
        index=False,
        encoding="utf-8-sig",
    )

    summary = summarize(successful_raw)
    summary.to_csv(
        os.path.join(args.output, "summary.csv"),
        index=False,
        encoding="utf-8-sig",
    )
    pairwise = pairwise_statistics(successful_raw)
    pairwise.to_csv(
        os.path.join(args.output, "pairwise_statistics.csv"),
        index=False,
        encoding="utf-8-sig",
    )

    attacks_path = args.attacks or os.path.join(
        os.path.dirname(args.input),
        "attack_results.csv",
    )
    risk_path = args.risk or os.path.join(
        os.path.dirname(args.input),
        "risk_timeline.csv",
    )
    attacks = (
        pd.read_csv(attacks_path, keep_default_na=False)
        if os.path.exists(attacks_path)
        else pd.DataFrame()
    )
    risk = (
        pd.read_csv(risk_path, keep_default_na=False)
        if os.path.exists(risk_path)
        else pd.DataFrame()
    )

    plot_lifecycle(summary, args.output)
    plot_components(summary, args.output)
    plot_attribute_scaling(summary, args.output)
    plot_sessions(summary, args.output)
    plot_risk(risk, args.output)
    plot_risk_control_loop(summary, args.output)
    plot_exposure(summary, args.output)
    plot_network(summary, args.output)
    plot_concurrency(summary, args.output)
    plot_full_auth_concurrency(summary, args.output)
    plot_dependency(summary, args.output)
    plot_soft_revocation(summary, args.output)
    plot_hard_revocation(summary, args.output)
    attack_summary_and_plot(attacks, args.output)
    write_notes(args.output)
    print(f"Summary, statistics, and figures written to: {args.output}")


if __name__ == "__main__":
    main()
