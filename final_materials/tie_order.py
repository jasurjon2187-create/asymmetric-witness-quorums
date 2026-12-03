"""Repeat the Section 8.4 equal-time control using the archived abstract simulator."""
import argparse
from collections import Counter
import csv
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "race"))
import race_des


class WithdrawalFirstAtZero(race_des.Sim):
    """Swap only the enqueue order of the two initial events at time zero."""

    def push(self, t, kind, payload):
        if t == 0 and kind == "start_exec":
            self.pending_initial_execution = (t, kind, payload)
            return
        super().push(t, kind, payload)
        if t == 0 and kind == "start_withdraw":
            super().push(*self.pending_initial_execution)


def simulate(sim_type, order):
    n, f, q = 7, 2, 5
    profile = "WAN-sequenced"
    base, sigma = race_des.profile(profile, n)
    rng = random.Random("20261109-2-WAN-sequenced-V-0.0-0-1.0")
    outcomes = Counter()
    changes = 0
    for _ in range(5000):
        backend = race_des.AbsBackend("V", n, q)
        sim = sim_type("V", f, 0.0, base, sigma, rng, backend,
                       tau=race_des.tau_for(base), offline=(), sequenced=True)
        outcome, _ = sim.run()
        outcomes[outcome] += 1
        changes += int(sim.view_started > 0)
    return dict(profile=profile, variant="V", n=n, q=q, delta_ms=0, offline=0,
                service_scale=1, first_submission=order, trials=5000,
                executed=outcomes["EXECUTED"], withdrawn=outcomes["WITHDRAWN"],
                undecided=outcomes["UNDECIDED"], view_change=changes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE / "TIE_ORDER.csv")
    args = parser.parse_args()
    rows = [simulate(race_des.Sim, "bank"),
            simulate(WithdrawalFirstAtZero, "payer")]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
