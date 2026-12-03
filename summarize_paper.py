"""Recompute the paper's tabulated values from the archived raw CSV files."""
import csv
import json
from pathlib import Path
from statistics import median, quantiles

ROOT = Path(__file__).resolve().parent


def records(stage, name):
    with (ROOT / stage / "results" / name).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def summarize():
    scenarios = records("protocol", "XXXII_SCENARIOS.csv")
    timings = records("protocol", "XXXII_TIMINGS.csv")
    sizes = records("ledger", "XXXIII_SIZES.csv")
    table3, table4, table5, comparisons = [], [], [], []
    for f in ("1", "2"):
        n = 3 * int(f) + 1
        for scenario in sorted({r["scenario"] for r in scenarios}):
            rows = [r for r in scenarios if r["f"] == f and r["scenario"] == scenario]
            table3.append({"n": n, "scenario": scenario, "pairs": len(rows),
                "V_certified": sum(int(r["baseline_certified"]) for r in rows),
                "A_certified": sum(int(r["fence_certified"]) for r in rows),
                "V_contacts": median(int(r["baseline_witness_contacts"]) for r in rows),
                "A_contacts": median(int(r["fence_witness_contacts"]) for r in rows)})
        benchmark = {}
        for method, label in (("T", "B2_ONE_PHASE"), ("V", "B0_TWO_PHASE"), ("A", "N1_FENCE")):
            rows = [r for r in timings if r["f"] == f and r["method"] == label]
            ms = [float(r["local_ms"]) for r in rows]
            benchmark[method] = dict(n=n, method=method, observations=len(ms),
                contacts=median(int(r["witness_requests"]) for r in rows),
                median_ms=median(ms), p95_ms=quantiles(ms, n=20, method="inclusive")[-1],
                certificate_bytes=median(int(r["certificate_bytes"]) for r in rows))
            table4.append(benchmark[method])
        storage = {}
        for r in sizes:
            if r["f"] == f and r["method"] in ("FULL", "REF"):
                storage[r["method"]] = dict(n=n, mode=r["method"], rows=int(r["rows"]),
                    local_outbox_payload_bytes=int(r["outbox_payload_bytes"]),
                    database_file_bytes=int(r["db_file_bytes"]),
                    external_evidence_bytes=int(r["external_evidence_total_bytes"]))
                table5.append(storage[r["method"]])
        comparisons.append(dict(n=n,
            median_time_reduction_pct=100*(1-benchmark["A"]["median_ms"]/benchmark["V"]["median_ms"]),
            certificate_reduction_pct=100*(1-benchmark["A"]["certificate_bytes"]/benchmark["V"]["certificate_bytes"]),
            queue_payload_reduction_pct=100*(1-storage["REF"]["local_outbox_payload_bytes"]/storage["FULL"]["local_outbox_payload_bytes"]),
            db_file_reduction_pct=100*(1-storage["REF"]["database_file_bytes"]/storage["FULL"]["database_file_bytes"])))
    return {"table_3": table3, "table_4": table4, "table_5": table5, "comparisons": comparisons}


if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2))
