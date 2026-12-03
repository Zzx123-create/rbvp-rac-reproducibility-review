from pathlib import Path

import pandas as pd


path = Path(
    "results_repeated_paper/combined/summary.csv"
)

df = pd.read_csv(path)

df["relative_ci_pct"] = (
    df["ci95_half_width"]
    / df["mean"].abs()
    * 100
)

cols = [
    "suite",
    "scheme",
    "scenario",
    "metric",
    "count",
    "mean",
    "std",
    "ci95_half_width",
    "relative_ci_pct",
]

result = df[cols].sort_values(
    "relative_ci_pct",
    ascending=False
)

result.to_csv(
    "results_repeated_paper/combined/stability_check.csv",
    index=False,
    encoding="utf-8-sig",
)

print(result.head(50).to_string(index=False))