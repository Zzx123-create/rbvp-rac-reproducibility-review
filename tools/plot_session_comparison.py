"""Reproduce the session comparison directly from the bundled CSV files."""
import argparse
import itertools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "figures"))
from generate_embedded_networked_session_fig3_style import create_figure, read_plot_data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    p2 = ROOT / "experiments/phase2"
    p3 = ROOT / "experiments/phase3"
    local = read_plot_data(
        p2 / "pi_session_summary.csv", p2 / "pi_session_raw.csv",
        "wall_ms", "status", "sample_success_n", ("local",),
    )
    network = read_plot_data(
        p3 / "network_session_summary.csv", p3 / "network_session_raw.csv",
        "complete_session_ms", "session_status", "session_success_n", ("cold", "warm"),
    )
    counts = {point[3] for point in itertools.chain(local.values(), network.values())}
    print(f"Formal sessions per plotted point: {sorted(counts)}")
    create_figure(local, network, args.output_dir)


if __name__ == "__main__":
    main()
