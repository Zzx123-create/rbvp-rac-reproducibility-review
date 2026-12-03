import json
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BASE_CONFIG = ROOT / "configs" / "paper.json"

# 五次独立正式运行。
# 一旦开始正式实验，不建议根据中途结果随意更改这些seed。
SEEDS = [
    20260712,
    20260810,
    20260907,
    20261005,
    20261102,
]

RESULT_ROOT = ROOT / "results_repeated_paper"
CONFIG_ROOT = RESULT_ROOT / "configs"

RESULT_ROOT.mkdir(exist_ok=True)
CONFIG_ROOT.mkdir(exist_ok=True)


def run(cmd):
    print("\n>>>", " ".join(map(str, cmd)))
    subprocess.run(cmd, cwd=ROOT, check=True)


for index, seed in enumerate(SEEDS, start=1):

    with open(BASE_CONFIG, "r", encoding="utf-8") as f:
        config = json.load(f)

    # 只改变随机种子。
    # 其他实验参数保持与正式paper.json完全一致。
    config["seed"] = seed

    output_name = f"run_{index:02d}_seed_{seed}"
    output_dir = RESULT_ROOT / output_name
    config_file = CONFIG_ROOT / f"paper_run_{index:02d}.json"

    with open(config_file, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)

    print("=" * 70)
    print(f"Formal experiment {index}/{len(SEEDS)}")
    print(f"Seed       : {seed}")
    print(f"Config     : {config_file}")
    print(f"Output     : {output_dir}")
    print("=" * 70)

    run([
        sys.executable,
        "run_experiment.py",
        "--config",
        str(config_file),
        "--output",
        str(output_dir),
    ])

    run([
        sys.executable,
        "analyze_results.py",
        "--input",
        str(output_dir / "raw_metrics.csv"),
        "--output",
        str(output_dir),
    ])

    # 每轮结束后稍作停顿，避免立即进入下一轮。
    # 不是实验测量的一部分。
    if index < len(SEEDS):
        print("Waiting 60 s before the next independent run...")
        time.sleep(60)

print("\nAll independent formal runs completed.")