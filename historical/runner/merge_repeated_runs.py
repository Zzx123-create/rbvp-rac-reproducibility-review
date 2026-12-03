import subprocess
import sys
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parent
RUN_ROOT = ROOT / "results_repeated_paper"
OUTPUT = RUN_ROOT / "combined"

OUTPUT.mkdir(parents=True, exist_ok=True)

run_dirs = sorted([
    p for p in RUN_ROOT.glob("run_*")
    if p.is_dir()
])

if not run_dirs:
    raise RuntimeError("No repeated formal runs were found.")


raw_frames = []
attack_frames = []
risk_frames = []


for campaign, run_dir in enumerate(run_dirs, start=1):

    print(f"Loading campaign {campaign}: {run_dir.name}")

    raw_path = run_dir / "raw_metrics.csv"

    if not raw_path.exists():
        raise RuntimeError(f"Missing {raw_path}")

    raw = pd.read_csv(raw_path)

    # 保留原始run_id，同时增加campaign方便追溯
    raw["campaign"] = campaign

    # analyze.py的配对统计按repetition配对。
    # 不同独立运行的repetition会重新从0开始，因此将其转换成
    # 全局唯一编号，避免不同campaign发生错误配对。
    raw["original_repetition"] = raw["repetition"]
    raw["repetition"] = (
        campaign * 100000
        + pd.to_numeric(
            raw["original_repetition"],
            errors="coerce"
        ).fillna(0).astype(int)
    )

    raw_frames.append(raw)

    attack_path = run_dir / "attack_results.csv"
    if attack_path.exists():
        attacks = pd.read_csv(attack_path)
        attacks["campaign"] = campaign
        attacks["original_repetition"] = attacks["repetition"]
        attacks["repetition"] = (
            campaign * 100000
            + pd.to_numeric(
                attacks["original_repetition"],
                errors="coerce"
            ).fillna(0).astype(int)
        )
        attack_frames.append(attacks)

    risk_path = run_dir / "risk_timeline.csv"
    if risk_path.exists():
        risk = pd.read_csv(risk_path)
        risk["campaign"] = campaign
        risk_frames.append(risk)


combined_raw = pd.concat(
    raw_frames,
    ignore_index=True
)

combined_raw.to_csv(
    OUTPUT / "raw_metrics.csv",
    index=False,
    encoding="utf-8-sig",
)


if attack_frames:
    combined_attacks = pd.concat(
        attack_frames,
        ignore_index=True
    )
    combined_attacks.to_csv(
        OUTPUT / "attack_results.csv",
        index=False,
        encoding="utf-8-sig",
    )


if risk_frames:
    combined_risk = pd.concat(
        risk_frames,
        ignore_index=True
    )
    combined_risk.to_csv(
        OUTPUT / "risk_timeline.csv",
        index=False,
        encoding="utf-8-sig",
    )


cmd = [
    sys.executable,
    "analyze_results.py",
    "--input",
    str(OUTPUT / "raw_metrics.csv"),
    "--output",
    str(OUTPUT),
]

if attack_frames:
    cmd.extend([
        "--attacks",
        str(OUTPUT / "attack_results.csv"),
    ])

if risk_frames:
    cmd.extend([
        "--risk",
        str(OUTPUT / "risk_timeline.csv"),
    ])


print("\nRunning combined statistical analysis...")
subprocess.run(
    cmd,
    cwd=ROOT,
    check=True
)

print("\nCombined results written to:")
print(OUTPUT)