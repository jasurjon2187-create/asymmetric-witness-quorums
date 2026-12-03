"""Recreate the signed experiments and verify the deterministic article results.

Stages of the original artifact (XXXI, XXXII, XXXIII, extension) and of the
revision (verification, forensics, race, scaling, optional network) are rerun
into a separate output directory and compared with the archived results.
Timing values are never compared for equality; their measurement design and,
where meaningful, the direction of each comparison are checked instead.
"""
import argparse
import csv
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
EXACT = {
    "split_recovery": ["XXXI_SPLIT_RECOVERY.csv", "XXXI_RECOVERY_AGGREGATES.csv"],
    "protocol": ["XXXII_SCENARIOS.csv", "XXXII_QUORUM_ENUMERATION.csv", "XXXII_FUZZ.json"],
    "ledger": ["XXXIII_SCENARIOS.csv", "XXXIII_FAULTS.csv",
               "XXXIII_HARD_CRASHES.csv", "XXXIII_AVAILABILITY.csv"],
    "extension": ["summary.json", "availability_grid.csv"],
    "forensics": ["FORENSICS_SUMMARY.json", "FORENSICS_RESULTS.json"],
    "race": ["RACE_SWEEP.csv", "RACE_SUMMARY.json"],
}
ORIGINAL = ("split_recovery", "protocol", "ledger", "extension")


def command(cwd, *arguments, env=None):
    print(f"{cwd.name}: {' '.join(map(str, arguments))}", flush=True)
    subprocess.run([sys.executable, *map(str, arguments)], cwd=cwd, env=env, check=True)


def run_original(out, extension_only):
    if not extension_only:
        if not hasattr(os, "fork"):
            raise SystemExit("The complete run uses POSIX fork. Run it in Linux or WSL, or use --extension-only.")
        experiments = (
            ("split_recovery", "xxxi_experiment.py", "--seeds", "8", "--timing-reps", "120"),
            ("protocol", "xxxii_experiment.py", "--seeds", "12", "--reps", "160"),
            ("ledger", "xxxiii_experiments.py", "--seeds", "8", "--reps", "120"),
        )
        for stage, script, *options in experiments:
            cwd = ROOT / stage
            env = dict(os.environ, PYTHONPATH=str(cwd / "src"))
            command(cwd, "-m", "unittest", "discover", "-s", "tests", "-q", env=env)
            command(cwd, "src/" + script, "--out", out / stage, *options, env=env)
        command(ROOT / "protocol", "src/xxxii_fuzz.py", "--trials", "512",
                "--out", out / "protocol" / "XXXII_FUZZ.json")
    command(ROOT, "extension/validate_boundaries.py", "--out", out / "extension")
    command(ROOT, "make_figures.py", "--out", out / "figures",
            "--grid", out / "extension" / "availability_grid.csv")


def run_revision(out, network):
    command(ROOT / "forensics", "-m", "unittest", "discover", "-s", "tests", "-q")
    command(ROOT / "verification", "-m", "unittest", "discover", "-s", "tests", "-q")
    command(ROOT / "network", "-m", "unittest", "discover", "-s", "tests", "-q")
    command(ROOT / "race", "-m", "unittest", "discover", "-s", "tests", "-q")
    # Service-time calibration is a timing measurement: it is rerun into the output
    # directory for inspection, while the race simulation keeps using the archived
    # calibration so that its results stay deterministic.
    command(ROOT, "race/calibrate_service_times.py", "--out", out / "race", "--reps", "100", "--warmup", "10")
    command(ROOT, "forensics/src/forensics_experiment.py", "--out", out / "forensics")
    command(ROOT, "verification/model_check.py", "--out", out / "verification")
    command(ROOT, "verification/impl_check.py", "--out", out / "verification")
    command(ROOT, "verification/impl_check_rollback.py", "--out", out / "verification")
    command(ROOT, "race/race_des.py", "--out", out / "race", "--trials", "5000", "--xv-trials", "25")
    command(ROOT, "scaling/scale_bench.py", "--out", out / "scaling")
    if network == "full":
        command(ROOT, "network/src/net_bench.py", "--out", out / "network")
    elif network == "quick":
        command(ROOT, "network/src/net_bench.py", "--out", out / "network", "--fs", "1,2",
                "--reps", "LAN:30,WAN:5", "--tp-ops", "100")


def normalized(path):
    with path.open(encoding="utf-8", newline="") as fh:
        if path.suffix == ".csv":
            return list(csv.DictReader(fh))
        return json.load(fh)


def strip_seconds(obj):
    if isinstance(obj, dict):
        return {k: strip_seconds(v) for k, v in obj.items() if k != "seconds"}
    if isinstance(obj, list):
        return [strip_seconds(x) for x in obj]
    return obj


def timing_shape(path, trial_column, expected_trials, methods):
    rows = normalized(path)
    actual = {(int(r["f"]), int(r[trial_column]), r["method"]) for r in rows}
    expected = {(f, rep, method) for f in (1, 2) for rep in range(expected_trials)
                for method in methods}
    if actual != expected or len(actual) != len(rows):
        raise AssertionError(f"Unexpected measurement design in {path.name}")
    return len(rows)


def verify(out, extension_only, revision, network):
    import cryptography
    from collections import Counter
    status = {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
              "cryptography": cryptography.__version__, "platform": platform.platform(),
              "matched_files": {}}
    stages = [s for s in EXACT if (s in ORIGINAL and (not extension_only or s == "extension"))
              or (s not in ORIGINAL and revision)]
    if revision == "only":
        stages = [s for s in EXACT if s not in ORIGINAL]
    for stage in stages:
        for name in EXACT[stage]:
            a = normalized(ROOT / stage / "results" / name)
            b = normalized(out / stage / name)
            if a != b:
                raise AssertionError(f"Regenerated result differs from the reference: {stage}/{name}")
            status["matched_files"][f"{stage}/{name}"] = len(b) if isinstance(b, list) else True
    if revision:
        for name in ("MODEL_CHECK.json", "IMPL_CHECK.json", "IMPL_CHECK_ROLLBACK.json"):
            a = strip_seconds(normalized(ROOT / "verification" / "results" / name))
            b = strip_seconds(normalized(out / "verification" / name))
            if a != b:
                raise AssertionError(f"Regenerated verification result differs: {name}")
            status["matched_files"][f"verification/{name} (without run times)"] = True
        a = normalized(ROOT / "scaling" / "results" / "SCALING.csv")
        b = normalized(out / "scaling" / "SCALING.csv")
        key = lambda rows: [(r["n"], r["method"], r["certificate_bytes"], r["witness_signatures"]) for r in rows]
        if key(a) != key(b):
            raise AssertionError("Certificate sizes differ in scaling/SCALING.csv")
        faster = all(float(x["verify_median_ms"]) < float(y["verify_median_ms"])
                     for x in b for y in b if x["n"] == y["n"] and x["method"] == "A" and y["method"] == "V")
        status["scaling_sizes_matched_and_A_verifies_faster_than_V"] = faster
        cal = normalized(out / "race" / "SERVICE_CALIBRATION.json")
        ref = normalized(ROOT / "race" / "results" / "SERVICE_CALIBRATION.json")
        if sorted(cal["medians_by_f"]["1"]) != sorted(ref["medians_by_f"]["1"]):
            raise AssertionError("Calibration stages differ from the archived calibration")
        status["service_calibration_stages"] = sorted(cal["medians_by_f"]["1"])
        if network:
            s = normalized(out / "network" / "NET_SUMMARY.json")
            status["network_A_median_below_V_in_all_configurations"] = all(
                v["A"]["median_ms"] < v["V"]["median_ms"] for v in s["latency"].values())
            status["network_operation_status"] = s.get("status_counts")
            status["network_replies_cancelled_after_drain"] = s.get("replies_cancelled_after_drain")
    if not extension_only and revision != "only":
        status["timing_rows"] = {
            "protocol": timing_shape(out / "protocol" / "XXXII_TIMINGS.csv", "rep", 160, ("B0_TWO_PHASE", "N1_FENCE", "B2_ONE_PHASE")),
            "split_recovery": timing_shape(out / "split_recovery" / "XXXI_NORMAL_TIMINGS.csv", "trial", 120, ("LEGACY_1ROUND", "PREPARE_FINAL_2ROUND")),
            "ledger": timing_shape(out / "ledger" / "XXXIII_TIMINGS.csv", "rep", 120, ("NONE", "FULL", "REF")),
        }
        sizes = normalized(out / "ledger" / "XXXIII_SIZES.csv")
        by_f = Counter((r["f"], r["method"]) for r in sizes)
        if set(by_f) != {(f, m) for f in ("1", "2") for m in ("NONE", "FULL", "REF")} or max(by_f.values()) != 1:
            raise AssertionError("Unexpected storage design")
        for f in ("1", "2"):
            values = {r["method"]: r for r in sizes if r["f"] == f}
            full, ref = values["FULL"], values["REF"]
            if (int(ref["outbox_payload_bytes"]) >= int(full["outbox_payload_bytes"])
                or int(ref["db_file_bytes"]) >= int(full["db_file_bytes"])
                or ref["external_evidence_total_bytes"] != full["external_evidence_total_bytes"]):
                raise AssertionError(f"Storage comparison differs for f={f}")
        status["storage_direction_and_equal_export"] = True
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "reproduced")
    parser.add_argument("--extension-only", action="store_true",
                        help="original Windows-compatible subset only")
    parser.add_argument("--revision-only", action="store_true",
                        help="only the stages added in the revision")
    parser.add_argument("--network", choices=("none", "quick", "full"), default="none",
                        help="networked prototype: quick smoke run (~3 min) or full run (~40 min)")
    args = parser.parse_args()
    out = args.out.resolve()
    protected = {"split_recovery", "protocol", "ledger", "extension", "forensics", "verification",
                 "race", "scaling", "network"}
    if out == ROOT or ROOT in out.parents and out.relative_to(ROOT).parts[0] in protected:
        parser.error("Use a separate output directory to preserve the archived results.")
    if not args.revision_only:
        run_original(out, args.extension_only)
    revision = None if args.extension_only else ("only" if args.revision_only else True)
    if revision:
        run_revision(out, args.network)
        command(ROOT, "make_figures_v2.py", "--out", out / "figures", "--data", out)
    verdict = json.dumps(verify(out, args.extension_only, revision,
                                args.network != "none"), indent=2) + "\n"
    (out / "reproduction_checks.json").write_text(verdict, encoding="utf-8")
    print(verdict, end="")


if __name__ == "__main__":
    main()
