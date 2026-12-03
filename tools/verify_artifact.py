"""Verify the checksum inventory and key raw-data counts without dependencies."""
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_inventory(inventory, directory):
    seen = set()
    for line in inventory.read_text(encoding="utf-8").splitlines():
        expected, name = line.split("  ", 1)
        path = (directory / name).resolve()
        require(path.is_relative_to(directory.resolve()) and path.is_file(), f"Missing or invalid file: {name}")
        require(name not in seen and checksum(path) == expected, f"Hash mismatch or duplicate: {name}")
        seen.add(name)
    return len(seen)


def read_csv(relative_path):
    with (ROOT / relative_path).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def groups_of_sessions(rows, status, extra=()):
    samples = [row for row in rows if row["phase"] == "sample"]
    groups = Counter(tuple(row[k] for k in ("scheme", "access_count", *extra)) for row in samples)
    require(all(count == 150 for count in groups.values()), "Session group has an unexpected sample count")
    require(all(row[status] == "success" and row["access_count"] == row["protected_reads"]
                for row in samples), "A measured session did not complete its planned reads")
    return len(groups), sum(int(row["protected_reads"]) for row in samples)


def main():
    files = verify_inventory(ROOT / "SHA256SUMS", ROOT)
    pinned = verify_inventory(ROOT / "prototype/ORIGINAL.sha256", ROOT / "prototype/source")
    phase4 = ROOT / "experiments/phase4"
    verify_inventory(phase4 / "SHA256SUMS", phase4)
    identity = json.loads((ROOT / "docs/source_identity.json").read_text(encoding="utf-8"))
    require(pinned == identity["included_original_source_files"], "Unexpected prototype inventory size")
    require(checksum(ROOT / "prototype/ORIGINAL.sha256") == identity["curated_manifest_sha256"],
            "Packaged prototype manifest does not match the recorded pin")

    negative = [row for row in read_csv("historical/results/combined/attack_results.csv")
                if row["scheme"] == "adaptive_pop_dual"]
    classes = {row["attack"] for row in negative}
    campaigns = {row["campaign"] for row in negative}
    class_cells = Counter((row["attack"], row["campaign"]) for row in negative)
    require(len(classes) == 21 and len(campaigns) == 5 and len(class_cells) == 105
            and all(n == 30 for n in class_cells.values()), "Unexpected negative-test coverage")
    require(all(row["accepted"] == "False" and row["pass"] == "True" for row in negative),
            "Unexpected proposed-scheme negative-test outcome")
    source_runs = sorted((ROOT / "historical/results").glob("run_*/attack_results.csv"))
    require(len(source_runs) == 5, "Expected five raw historical negative-test campaigns")
    for file in source_runs:
        rows = [r for r in read_csv(file.relative_to(ROOT)) if r["scheme"] == "adaptive_pop_dual"]
        counts = Counter(r["attack"] for r in rows)
        require(set(counts) == classes and all(n == 30 for n in counts.values())
                and all(r["accepted"] == "False" and r["pass"] == "True" for r in rows),
                f"Unexpected campaign coverage or outcome: {file.parent.name}")

    p2_counts = groups_of_sessions(read_csv("experiments/phase2/pi_session_raw.csv"), "status")
    require(p2_counts == (10, 25800), "Unexpected Pi session/read count")
    scaling = read_csv("experiments/phase2/pi_attribute_scaling_raw.csv")
    require({(int(r["attrs_per_vc"]), int(r["total_attrs"]), int(r["disclosed_attrs"])) for r in scaling}
            == {(n, 3*n, 9) for n in (8, 16, 32, 64, 120)}, "Unexpected attribute settings")
    reused = [r for r in scaling if r["attrs_per_vc"] == "8"]
    require(Counter(r["phase"] for r in reused) == {"sample": 300, "warmup": 50},
            "Unexpected number of reused P2 E1 observations")
    components = {(r["campaign_id"], r["phase"], r["iteration"], r["operation"]): r
                  for r in read_csv("experiments/phase2/pi_component_raw.csv")}
    for row in reused:
        key = tuple(row[k] for k in ("campaign_id", "phase", "iteration", "operation"))
        match = components.get(key)
        require(match and all(row[k] == match[k] for k in row if k != "sample_origin"),
                f"P2 reuse differs from E1 source sample: {key}")
    p3_counts = groups_of_sessions(
        read_csv("experiments/phase3/network_session_raw.csv"), "session_status", ("connection_mode",),
    )
    require(p3_counts == (20, 51600), "Unexpected network session/read count")
    exposure = Counter(r["phase"] for r in read_csv("experiments/phase4/exposure_trial_summary.csv"))
    require(exposure == {"pilot": 30, "formal": 276}, "Unexpected exposure campaign size")
    p5 = [r for r in read_csv("experiments/phase5/reauth_run_summary.csv") if r["stage"] == "formal"]
    require(len(p5) == 21 and sum(int(r["scheduled_demand_count"]) for r in p5) == 16800,
            "Unexpected P5 formal run or demand count")
    require(sum(int(r["events"]) for r in p5) == 96, "Unexpected P5 formal revocation count")

    print(f"Verified {files} package files, including {pinned} pinned original prototype files.")
    print(f"Historical negative tests: 0 accepted / {len(negative)} proposed-scheme observations across {len(classes)} classes.")
    print("P2: 1,500 formal local sessions and 25,800 reads. Attribute relation and E1 reuse verified.")
    print("P3: 3,000 formal mTLS sessions and 51,600 reads. Cold and warm groups verified separately.")
    print("P4: 30 pilot and 276 formal trials. P5: 21 formal runs, 16,800 demands and 96 revocations.")


if __name__ == "__main__":
    main()
