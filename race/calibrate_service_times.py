"""Calibrate per-message service times for the race simulation.

For each committee size (f = 1, 2) this times the artifact's own handlers on
file-backed SQLite databases in WAL mode with synchronous=FULL, separately for
every path the simulation uses:

  Variant A (FenceWitness):     A_PREPARE_C, A_FINAL_C, A_FENCE
                                A_REFUSED_PREPARE (fenced witness), A_REFUSED_FINAL
                                (fenced witness), A_REFUSED_FENCE (finalized witness)
  Variant V (RecoveryWitness):  V_PREPARE_C, V_FINAL_C, V_PREPARE_R, V_FINAL_R,
                                V_REFUSED_PREPARE, V_REFUSED_FINAL,
                                V_NEWVIEW (no lock), V_NEWVIEW_LOCKED,
                                V_PREPARE_VIEW1 (VIEW certificate without locks),
                                V_PREPARE_VIEW1_LOCKED (VIEW certificate with a lock),
                                V_REFUSED_PREPARE_VIEW1, V_FINAL_VIEW1
  Collector (per reply):        COLLECTOR_VERIFY_VOTE, COLLECTOR_VERIFY_REPORT,
                                COLLECTOR_VERIFY_REPORT_LOCKED

and, for reference, the components of a vote (principal-event verification,
PREPARE-certificate verification, one signature, one durable write). Each
handler time is a whole handler; the simulation never adds components on top of
it. Raw observations go to SERVICE_CALIBRATION.csv and medians to
SERVICE_CALIBRATION.json, which race_des.py loads. Fresh transactions are used
so that no measured call is an idempotent replay.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))

import cryptography  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import new_txn, signed_event, verify_event, canon, shahex, unb64  # noqa: E402
from xxxi_core import RecoveryGroup, VERSION, msg, status_signable  # noqa: E402
from xxxii_core import FenceGroup  # noqa: E402


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def durable(conn):
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=FULL')


def ms(t0):
    return (time.perf_counter_ns() - t0) / 1e6


def calibrate(f, reps, warmup, d):
    user, bank = key('cal-user'), key('cal-bank')
    keys = [key(f'cal-w{i}') for i in range(3 * f + 1)]
    a = FenceGroup(f, user.public_key(), bank.public_key(), keys=keys, db_dir=Path(d) / f'A{f}')
    v = RecoveryGroup(f, user.public_key(), bank.public_key(), keys=keys, db_dir=Path(d) / f'V{f}')
    for nd in a.nodes + v.nodes:
        durable(nd.db)
    raw = Path(d) / f'raw{f}.db'
    rconn = sqlite3.connect(str(raw), isolation_level=None)
    durable(rconn)
    rconn.execute('CREATE TABLE t(k TEXT PRIMARY KEY, v BLOB)')
    rows = []
    n, q = a.policy.n, a.policy.q
    pubs = v.pubs

    def timed(obs, name, fn, expect=True):
        t0 = time.perf_counter_ns()
        r = fn()
        obs[name] = ms(t0)
        assert (r is not None and r is not False) == expect, name
        return r

    try:
        for k in range(warmup + reps):
            rec = k >= warmup
            obs = {}
            # ---------------- variant A
            tx = new_txn(f'CAL-A-{f}-{k}', 'synthetic-account', 'synthetic-payee', 100)
            a.register_transaction(tx)
            txid = tx['txn_id']
            ce = signed_event('COMMIT', tx, user, bank_key=bank)
            re = signed_event('REVOKE', tx, user)
            s0 = timed(obs, 'A_PREPARE_C', lambda: a.nodes[0].prepare(ce, txid, 0))
            votes = [{'id': 0, 'signature': s0}] + [
                {'id': i, 'signature': a.nodes[i].prepare(ce, txid, 0)} for i in range(1, q)]
            pqc = a.prepare_qc(ce, 0, votes)
            timed(obs, 'A_FINAL_C', lambda: a.nodes[0].final(ce, txid, pqc))
            timed(obs, 'A_FENCE', lambda: a.nodes[n - 1].fence(re, txid))
            timed(obs, 'A_REFUSED_PREPARE', lambda: a.nodes[n - 1].prepare(ce, txid, 0), False)
            timed(obs, 'A_REFUSED_FINAL', lambda: a.nodes[n - 1].final(ce, txid, pqc), False)
            timed(obs, 'A_REFUSED_FENCE', lambda: a.nodes[0].fence(re, txid), False)
            # components (reference only)
            t0 = time.perf_counter_ns()
            assert verify_event(ce, user.public_key(), bank.public_key())
            obs['COMP_EVENT_VERIFY'] = ms(t0)
            t0 = time.perf_counter_ns()
            assert a.check_prepare_qc(pqc, txid)
            obs['COMP_PREPARE_CERT_VERIFY'] = ms(t0)
            t0 = time.perf_counter_ns()
            keys[0].sign(b'calibration-message' + txid.encode())
            obs['COMP_SIGN'] = ms(t0)
            t0 = time.perf_counter_ns()
            rconn.execute('BEGIN IMMEDIATE')
            rconn.execute('INSERT INTO t VALUES(?,?)', (txid, os.urandom(64)))
            rconn.execute('COMMIT')
            obs['COMP_DURABLE_WRITE'] = ms(t0)
            # collector: verify one reply
            m = msg('PREPARE', a.policy_id, txid, 0, shahex(canon(ce)))
            t0 = time.perf_counter_ns()
            pubs[0].verify(unb64(s0), m)
            obs['COLLECTOR_VERIFY_VOTE'] = ms(t0)
            # ---------------- variant V, execution and withdrawal values
            txc = new_txn(f'CAL-VC-{f}-{k}', 'synthetic-account', 'synthetic-payee', 100)
            tc = txc['txn_id']
            vce = signed_event('COMMIT', txc, user, bank_key=bank)
            vre = signed_event('REVOKE', txc, user)
            s0 = timed(obs, 'V_PREPARE_C', lambda: v.nodes[0].prepare(vce, tc, 0))
            vv = [{'id': 0, 'signature': s0}] + [
                {'id': i, 'signature': v.nodes[i].prepare(vce, tc, 0)} for i in range(1, q)]
            vpqc = v.prepare_qc(vce, 0, vv)
            timed(obs, 'V_FINAL_C', lambda: v.nodes[0].final(vce, tc, vpqc))
            timed(obs, 'V_PREPARE_R', lambda: v.nodes[n - 1].prepare(vre, tc, 0))
            timed(obs, 'V_REFUSED_PREPARE', lambda: v.nodes[0].prepare(vre, tc, 0), False)
            timed(obs, 'V_REFUSED_FINAL', lambda: v.nodes[n - 1].final(vce, tc, vpqc), False)
            r0 = timed(obs, 'V_NEWVIEW_LOCKED', lambda: v.nodes[0].new_view(tc, 1))
            r1 = timed(obs, 'V_NEWVIEW', lambda: v.nodes[1].new_view(tc, 1))
            t0 = time.perf_counter_ns()
            pubs[1].verify(unb64(r1['signature']), status_signable(v.policy_id, tc, 1, r1['lock']))
            obs['COLLECTOR_VERIFY_REPORT'] = ms(t0)
            t0 = time.perf_counter_ns()
            pubs[0].verify(unb64(r0['signature']), status_signable(v.policy_id, tc, 1, r0['lock']))
            assert v.check_prepare_qc(r0['lock'], tc)
            obs['COLLECTOR_VERIFY_REPORT_LOCKED'] = ms(t0)
            reports = [r0, r1] + [v.nodes[i].new_view(tc, 1) for i in range(2, q)]
            vc_locked = dict(version=VERSION, policy_id=v.policy_id, target_view=1, reports=reports)
            timed(obs, 'V_PREPARE_VIEW1_LOCKED', lambda: v.nodes[1].prepare(vce, tc, 1, vc_locked))
            # withdrawal value through PREPARE/FINAL
            txr = new_txn(f'CAL-VR-{f}-{k}', 'synthetic-account', 'synthetic-payee', 100)
            tr = txr['txn_id']
            rre = signed_event('REVOKE', txr, user)
            vr = [{'id': i, 'signature': v.nodes[i].prepare(rre, tr, 0)} for i in range(1, q + 1)]
            rpqc = v.prepare_qc(rre, 0, vr)
            timed(obs, 'V_FINAL_R', lambda: v.nodes[1].final(rre, tr, rpqc))
            # recovery in view 1 without locks
            txv = new_txn(f'CAL-VV-{f}-{k}', 'synthetic-account', 'synthetic-payee', 100)
            tv = txv['txn_id']
            wre = signed_event('REVOKE', txv, user)
            wce = signed_event('COMMIT', txv, user, bank_key=bank)
            vc = dict(version=VERSION, policy_id=v.policy_id, target_view=1,
                      reports=[v.nodes[i].new_view(tv, 1) for i in range(q)])
            s1 = timed(obs, 'V_PREPARE_VIEW1', lambda: v.nodes[0].prepare(wre, tv, 1, vc))
            timed(obs, 'V_REFUSED_PREPARE_VIEW1', lambda: v.nodes[0].prepare(wce, tv, 1, vc), False)
            v1 = [{'id': 0, 'signature': s1}] + [
                {'id': i, 'signature': v.nodes[i].prepare(wre, tv, 1, vc)} for i in range(1, q)]
            pqc1 = v.prepare_qc(wre, 1, v1)
            timed(obs, 'V_FINAL_VIEW1', lambda: v.nodes[0].final(wre, tv, pqc1))
            if rec:
                for stage, val in obs.items():
                    rows.append(dict(f=f, n=n, rep=k - warmup, stage=stage, ms=round(val, 5)))
    finally:
        a.close()
        v.close()
        rconn.close()
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'race' / 'results')
    ap.add_argument('--reps', type=int, default=300)
    ap.add_argument('--warmup', type=int, default=30)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=os.environ.get('WQ_TMP')) as d:
        for f in (1, 2):
            rows += calibrate(f, a.reps, a.warmup, d)
    with (a.out / 'SERVICE_CALIBRATION.csv').open('w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    med = {}
    for f in (1, 2):
        med[str(f)] = {st: round(statistics.median(r['ms'] for r in rows if r['f'] == f and r['stage'] == st), 4)
                       for st in sorted({r['stage'] for r in rows})}
    out = dict(description='Median handler and component times (ms) on file-backed SQLite, WAL, synchronous=FULL',
               reps=a.reps, warmup=a.warmup, medians_by_f=med,
               environment=dict(python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                                cryptography=cryptography.__version__, cpus=os.cpu_count(),
                                platform=platform.platform()))
    (a.out / 'SERVICE_CALIBRATION.json').write_text(json.dumps(out, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    main()
