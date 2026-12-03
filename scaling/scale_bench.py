"""Committee-size scaling of certificate size and offline verification cost.

For f = 1..10 (n = 3f+1 = 4..31) this builds, in one process, a withdrawal
certificate for T (one-phase terminal vote), V (PREPARE+FINAL for the
withdrawal) and A (FENCE), and A's execution certificate (PREPARE+FINAL for
COMMIT). It reports canonical-JSON certificate bytes, Ed25519 signatures per
certificate, and the median time for an offline verifier holding public keys
only to check the certificate (ledger CertificateVerifier for V/A, the T group
verifier for T).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'ledger' / 'src'))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import new_txn, signed_event, canon, QuorumPolicy, WitnessGroup  # noqa: E402
from xxxi_core import RecoveryGroup  # noqa: E402
from xxxii_core import FenceGroup  # noqa: E402
from xxxiii_ledger import from_group  # noqa: E402


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def med_time(fn, reps):
    import gc
    for _ in range(10):                 # warm-up
        fn()
    gc.collect()
    gc.disable()
    xs = []
    for _ in range(reps):
        t0 = time.perf_counter_ns()
        ok = fn()
        xs.append((time.perf_counter_ns() - t0) / 1e6)
        assert ok
    gc.enable()
    return statistics.median(xs)


def one(f, reps):
    n = 3 * f + 1
    user, bank = key(f's-user-{f}'), key(f's-bank-{f}')
    keys = [key(f's-w{f}-{i}') for i in range(n)]
    t = WitnessGroup(QuorumPolicy(f), bank.public_key(), user.public_key(), keys=keys)
    v = RecoveryGroup(f, user.public_key(), bank.public_key(), keys=keys)
    a = FenceGroup(f, user.public_key(), bank.public_key(), keys=keys)
    rows = []
    try:
        tx = new_txn(f'scale-{f}', 'synthetic-account', 'synthetic-payee', 4700)
        a.register_transaction(tx)
        txid = tx['txn_id']
        rev = signed_event('REVOKE', tx, user)
        com = signed_event('COMMIT', tx, user, bank_key=bank)
        # T
        ct = t.solicit(rev, user.public_key())['certificate']
        # V withdrawal
        pq, _ = v.prepare_round(rev, txid)
        cv, _ = v.final_round(rev, txid, pq)
        # A withdrawal
        ca, _ = a.fence_round(rev, txid)
        # A execution on a second transaction
        tx2 = new_txn(f'scale-exec-{f}', 'synthetic-account', 'synthetic-payee', 4700)
        a.register_transaction(tx2)
        com2 = signed_event('COMMIT', tx2, user, bank_key=bank)
        pq2, _ = a.prepare_round(com2, tx2['txn_id'])
        ce, _ = a.final_round(com2, tx2['txn_id'], pq2)
        ver_v, ver_a = from_group(v), from_group(a)
        cases = [('T', ct, 2 * f + 1, lambda: t.verify(ct, user.public_key())),
                 ('V', cv, 2 * (2 * f + 1), lambda: v.check_final(cv, txid)),
                 ('A', ca, 2 * f + 1, lambda: ver_a.verify(ca, 'REVOKE', tx)),
                 ('A_EXEC', ce, 2 * (2 * f + 1), lambda: ver_a.verify(ce, 'COMMIT', tx2))]
        for name, cert, sigs, fn in cases:
            rows.append(dict(f=f, n=n, q=2 * f + 1, method=name, witness_signatures=sigs,
                             phases=1 if name in ('T', 'A') else 2,
                             messages_failure_free=2 * n * (1 if name in ('T', 'A') else 2),
                             certificate_bytes=len(canon(cert)),
                             verify_median_ms=round(med_time(fn, reps), 4)))
    finally:
        t.close(), v.close(), a.close()
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'scaling' / 'results')
    ap.add_argument('--reps', type=int, default=300)
    ap.add_argument('--fmax', type=int, default=10)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for f in range(1, a.fmax + 1):
        rows += one(f, a.reps)
        print(json.dumps(rows[-4:]), flush=True)
    with (a.out / 'SCALING.csv').open('w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    # linear fits bytes ~ a + b*n
    fits = {}
    for m in ('T', 'V', 'A', 'A_EXEC'):
        xs = [r['n'] for r in rows if r['method'] == m]
        ys = [r['certificate_bytes'] for r in rows if r['method'] == m]
        mx, my = statistics.mean(xs), statistics.mean(ys)
        b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
        fits[m] = dict(intercept=round(my - b * mx, 1), bytes_per_witness=round(b, 2))
    (a.out / 'SCALING_SUMMARY.json').write_text(json.dumps(dict(fits=fits), indent=2) + '\n')


if __name__ == '__main__':
    main()
