"""Plot the formal Pi and mTLS results using the original Fig. 3 visual style."""

import argparse
import csv
import hashlib
import itertools
import math
import shutil
import statistics
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, FormatStrFormatter, NullFormatter


BASENAME = "embedded_networked_session_fig3_style"
ACCESS_COUNTS = (1, 5, 10, 20, 50)
Y_TICKS = (0.5, 1, 2, 5, 10, 20, 50)
FULL = "full_rbvp_each_access"
RAC = "adaptive_pop_dual"
LABELS = {FULL: "Full RBVP per access", RAC: "RBVP-RAC"}
# Original Fig. 3, SSI_RAC_V4.1/src/ssi_rac/analyze.py,
# _plot_session_baseline_panels: scheme colors, solid circles, dotted diamonds.
SCHEME_STYLE = {
    FULL: {"color": "#2ca02c", "linestyle": "-", "marker": "o"},
    RAC: {"color": "#1f77b4", "linestyle": ":", "marker": "D"},
}
WARM_LINE_COLORS = {FULL: "#17641f", RAC: "#1c5277"}
CAPTION = (
    "Fig. X. Mean cumulative session latency on the Raspberry Pi and in the "
    "dual-host mTLS setting for different numbers of protected reads per session "
    "(150 measured sessions per configuration and session length). "
    "Error bars show 95% confidence intervals."
)

# The summary CSV is the authoritative plotting source. Raw samples are used only
# to check formal success counts and recompute statistics for comparison. If a
# published statistic disagrees with this check, the script prints a warning and
# still plots the published summary as requested. It never replaces a missing
# summary value with a raw calculation.


def archive_path(name, override):
    if override is not None:
        if not override.is_file():
            raise FileNotFoundError(override)
        return override.resolve()
    script_dir = Path(__file__).resolve().parent
    candidates = (Path("/mnt/data") / name, Path.cwd() / name,
                  Path.cwd() / "outputs" / name, script_dir.parent / name)
    for path in candidates:
        if path.is_file():
            return path.resolve()
    searched = "\n".join(f"  {p}" for p in candidates)
    raise FileNotFoundError(f"Could not find {name}. Searched:\n{searched}")


def extract_csv_pair(archive, temporary_root, phase, csv_stem):
    folder = temporary_root / phase
    folder.mkdir()
    with zipfile.ZipFile(archive) as source:
        manifest = source.read(f"{phase}/SHA256SUMS").decode("utf-8-sig")
        hashes = dict(line.split("  ", 1)[::-1] for line in manifest.splitlines() if line)
        files = []
        for suffix in ("summary", "raw"):
            name = f"{csv_stem}_{suffix}.csv"
            member = f"{phase}/{name}"
            target = folder / name
            with source.open(member) as stream, target.open("wb") as file:
                shutil.copyfileobj(stream, file)
            if hashlib.sha256(target.read_bytes()).hexdigest() != hashes.get(name):
                raise ValueError(f"Archive SHA256 does not match for {member}")
            print(f"Input {suffix:7} {archive} :: {member}")
            files.append(target)
    return files


def csv_rows(file):
    with file.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def group_key(row):
    return row.get("connection_mode", "local"), row["scheme"], int(row["access_count"])


def linear_percentile(sorted_values, quantile):
    position = (len(sorted_values) - 1) * quantile
    bottom = math.floor(position)
    top = math.ceil(position)
    return sorted_values[bottom] + (position - bottom) * (sorted_values[top] - sorted_values[bottom])


def check_from_raw(rows, metric):
    rounds = defaultdict(list)
    for row in rows:
        rounds[row["campaign_id"]].append(float(row[metric]))
    if len(rounds) != 5 or any(len(values) != 30 for values in rounds.values()):
        return None
    samples = [statistics.mean(values) for _, values in sorted(rounds.items())]
    bootstrap = sorted(statistics.mean(draw) for draw in itertools.product(samples, repeat=5))
    return (
        statistics.mean(float(row[metric]) for row in rows),
        linear_percentile(bootstrap, 0.025),
        linear_percentile(bootstrap, 0.975),
    )


def read_plot_data(summary_file, raw_file, metric, status_field, count_field, modes):
    expected = set(itertools.product(modes, LABELS, ACCESS_COUNTS))
    summary = {}
    for row in csv_rows(summary_file):
        key = group_key(row)
        if key in expected:
            if key in summary:
                raise ValueError(f"Duplicate summary row in {summary_file.name}: {key}")
            summary[key] = row

    raw = defaultdict(list)
    raw_status = defaultdict(list)
    for row in csv_rows(raw_file):
        if row["phase"] != "sample":
            continue
        key = group_key(row)
        if key not in expected:
            continue
        raw_status[key].append((row[status_field], row.get("error", "")))
        if row[status_field] == "success" and int(row["protected_reads"]) == key[2]:
            raw[key].append(row)

    points = {}
    for key in sorted(expected):
        row = summary.get(key)
        columns = [metric + suffix for suffix in ("_mean", "_mean_ci95_lower", "_mean_ci95_upper")]
        if row is None or any(not row.get(name, "").strip() for name in columns):
            failures = sorted({f"{status}: {error}" for status, error in raw_status[key]
                               if status != "success"})
            print(f"Skip {key}: summary row or statistics missing. "
                  f"Raw has {len(raw[key])} successful formal session(s). Errors: {failures}")
            continue
        formal_count = int(row[count_field])
        if formal_count <= 0 or int(row["protected_reads"]) != formal_count * key[2]:
            print(f"Skip {key}: summary does not contain fully completed formal sessions.")
            continue
        mean, low, high = (float(row[name]) for name in columns)
        if not all(math.isfinite(x) for x in (mean, low, high)) or not 0 < low <= mean <= high:
            print(f"Skip {key}: summary statistics are invalid for a logarithmic axis.")
            continue
        check = check_from_raw(raw[key], metric)
        if (len(raw[key]) != formal_count or check is None or
                not all(math.isclose(a, b, rel_tol=1e-10, abs_tol=1e-8)
                        for a, b in zip(check, (mean, low, high)))):
            print(f"Warning {key}: raw validation differs. Using the published summary.")
        points[key] = (mean / 1000, low / 1000, high / 1000, formal_count)
    return points


def plot_series(axis, points, mode, scheme):
    label = LABELS[scheme] + (f" — {mode.title()}" if mode != "local" else "")
    original = SCHEME_STYLE[scheme]
    color = original["color"]
    warm = mode == "warm"
    print(f"\n{label} [{mode}]\naccess_count       mean_s      ci_lower_s      ci_upper_s")
    means, below, above = [], [], []
    for count in ACCESS_COUNTS:
        point = points.get((mode, scheme, count))
        if point is None:
            means.append(math.nan)
            below.append(math.nan)
            above.append(math.nan)
            continue
        mean, low, high, _ = point
        means.append(mean)
        below.append(mean - low)
        above.append(high - mean)
        print(f"{count:>12} {mean:>12.9f} {low:>15.9f} {high:>15.9f}")

    # Keep the original Fig. 3 scheme markers for local and cold. A larger
    # hollow square identifies warm runs even where the plotted means coincide.
    handle = axis.errorbar(
        ACCESS_COUNTS, means, yerr=(below, above), label=label, color=color,
        linestyle=(0, (5, 3)) if warm else original["linestyle"],
        linewidth=1.5 if warm else 1.8,
        marker="s" if warm else original["marker"], markersize=8 if warm else 5,
        markerfacecolor="none" if warm else color, markeredgecolor=color,
        markeredgewidth=1.2 if warm else 0.8, capsize=3,
        capthick=0.9, elinewidth=1, zorder=4 if warm else 3,
    )
    if warm:
        # A lighter dash in the same color family remains visible where the
        # printed cold and warm paths share effectively the same coordinates.
        handle.lines[0].set_color(WARM_LINE_COLORS[scheme])
    return handle


def format_axes(axis, title):
    axis.set_title(title, fontsize=13, pad=8)
    axis.set_xlabel("Protected reads per session", labelpad=8)
    axis.set_ylabel("Cumulative latency (s, log scale)", labelpad=7)
    axis.set_yscale("log")
    axis.set_ylim(0.5, 60)
    axis.set_xlim(-1.3, 53)
    axis.set_xticks(ACCESS_COUNTS)
    axis.yaxis.set_major_locator(FixedLocator(Y_TICKS))
    axis.yaxis.set_major_formatter(FormatStrFormatter("%g"))
    axis.yaxis.set_minor_formatter(NullFormatter())
    axis.grid(axis="y", which="major", color="#e5e5e5", linewidth=0.72)
    axis.set_axisbelow(True)
    axis.tick_params(axis="both", which="major", direction="out", length=3.5, width=0.8)
    axis.tick_params(axis="y", which="minor", direction="out", length=2, width=0.7)


def create_figure(local_points, network_points, output_dir):
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.labelsize": 11,
        "axes.linewidth": 0.85,
        "legend.fontsize": 9,
        "pdf.fonttype": 42,
        "svg.fonttype": "path",
        "savefig.facecolor": "white",
    })
    figure, (local, network) = plt.subplots(1, 2, figsize=(13, 5.2), sharex=True, sharey=True)
    figure.subplots_adjust(left=0.066, right=0.984, top=0.845, bottom=0.132, wspace=0.21)
    figure.suptitle("Session latency across deployment settings", fontsize=14, y=0.974)

    for scheme in LABELS:
        plot_series(local, local_points, "local", scheme)
    for mode in ("cold", "warm"):
        for scheme in LABELS:
            plot_series(network, network_points, mode, scheme)

    format_axes(local, "(a) Raspberry Pi local")
    format_axes(network, "(b) Networked (mTLS)")
    network.tick_params(axis="y", labelleft=True)
    for axis in (local, network):
        axis.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="0.82",
                    framealpha=0.95, handlelength=2.7, borderpad=0.44, labelspacing=0.40)

    output_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "pdf", "svg"):
        target = output_dir / f"{BASENAME}.{ext}"
        figure.savefig(target, dpi=600 if ext == "png" else None)
        print(f"Saved {target.resolve()}")
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase2-zip", type=Path)
    parser.add_argument("--phase3-zip", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    pi_archive = archive_path("RBVP_RAC_Pi_phase2_results.zip", args.phase2_zip)
    net_archive = archive_path("RBVP_RAC_Phase3_Network_Results.zip", args.phase3_zip)
    workspace_temp = Path.cwd() / "work"
    workspace_temp.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="embedded_networked_v2_", dir=workspace_temp) as temporary:
        root = Path(temporary)
        pi_summary, pi_raw = extract_csv_pair(pi_archive, root, "phase2", "pi_session")
        net_summary, net_raw = extract_csv_pair(net_archive, root, "phase3", "network_session")
        local = read_plot_data(pi_summary, pi_raw, "wall_ms", "status", "sample_success_n", ("local",))
        network = read_plot_data(net_summary, net_raw, "complete_session_ms", "session_status",
                                 "session_success_n", ("cold", "warm"))
    create_figure(local, network, args.output_dir)
    counts = sorted({p[3] for p in itertools.chain(local.values(), network.values())})
    print(f"\nPlotted {len(local) + len(network)} points. Formal sessions per point: {counts}.")
    print("\nSuggested caption:")
    if counts == [150]:
        print(CAPTION)
    else:
        print(CAPTION.replace("150 measured sessions", "measured sessions"))


if __name__ == "__main__":
    main()
