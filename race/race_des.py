"""Discrete-event race analysis: concurrent execution and withdrawal.

The bank's collector starts the execution path at t = 0 (PREPARE, then FINAL
after q PREPARE replies). The payer's withdrawal is submitted at t = delta:
variant A sends FENCE; variant V proposes the withdrawal through PREPARE/FINAL
and, if neither value obtains a FINAL certificate within a timeout tau, a
recovery leader runs view changes (withdrawal-first proposal policy when no
lock is reported).

Network: one-way delay = base[collector][witness] * LogNormal(0, sigma) per
message. Every physical connection is FIFO in both directions: requests from a
collector to a witness, and replies from the witness to that collector. With
separate collectors each (collector, witness) pair is its own connection; with
the sequenced collector all three logical collectors (bank, payer, recovery
leader) share one connection per witness and one verification queue.

Time model: each witness serves one message at a time from a FIFO queue. When
it starts a message it runs the handler and charges the measured median time of
that whole handler for the variant, stage, value and outcome (new signature,
or refusal/replay), e.g. A_FENCE, V_PREPARE_R, V_PREPARE_VIEW1_LOCKED,
A_REFUSED_FINAL; components are never added on top of a whole handler. Each
collector verifies the replies it receives one at a time (COLLECTOR_VERIFY_*)
before counting them. All times come from results/SERVICE_CALIBRATION.json,
produced by calibrate_service_times.py on file-backed SQLite (WAL, FULL sync).
They are fixed medians, i.e. measured handler times used as fixed service-time
approximations; a sensitivity sweep scales them by 0.5 and 2 per variant.

Witness rules are abstract re-implementations of the artifact rules (checked
for conformance by verification/impl_check.py). A cross-validation mode drives
the artifact's FenceWitness / RecoveryWitness classes with the same sampled
schedules and requires identical outcomes and decision times.

Outcomes: EXECUTED (FINAL certificate for execution), WITHDRAWN (FENCE
certificate in A, FINAL certificate for the withdrawal in V), and, when no
certificate forms after every message has been processed:
  STALLED          (A) the durable votes themselves exclude both outcomes:
                   >= f+1 witnesses hold FINAL(C) and >= f+1 hold FENCE, so no
                   continuation can certify either (Theorem 3, all honest);
  BLOCKED_OFFLINE  (A) no certificate because crashed witnesses never answer,
                   although one would remain attainable if they returned;
  UNDECIDED        (V) no decision within the simulated views/horizon.
The cross-validation replays the same schedules -- same scheduler, delays and
service times -- through the artifact's witness classes; agreement validates
the witness decision logic under those schedules, not physical timings.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import heapq
import json
import math
import random
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CALIBRATION = Path(__file__).resolve().parent / 'results' / 'SERVICE_CALIBRATION.json'


def load_service(path=CALIBRATION):
    med = json.loads(Path(path).read_text())['medians_by_f']
    return {int(f): {k: v for k, v in d.items() if not k.startswith('COMP_')} for f, d in med.items()}


SERVICE_BY_F = load_service()


# --------------------------------------------------------------------------
# Abstract witness (mirrors xxxi_core.RecoveryWitness / xxxii_core.FenceWitness)
# --------------------------------------------------------------------------
class AbsWitness:
    def __init__(self, variant):
        self.variant = variant
        self.view = 0
        self.prep = {}
        self.fin = {}
        self.lock = None
        self.fenced = False
        self.reported = {}

    def prepare(self, v, val, vc):
        safe, maxlv = vc if vc is not None else (None, -1)
        if v == 0 and vc is not None:
            return None
        if v > 0 and safe is not None and safe != val:
            return None
        if self.variant == 'A' and val == 'C' and self.fenced:
            return None
        if v < self.view or (v > 0 and v != self.view):
            return None
        if self.lock is not None and self.lock[1] != val:
            if v == 0 or safe != val or maxlv < self.lock[0]:
                return None
        if v in self.prep:
            return 'ok' if self.prep[v] == val else None
        self.prep[v] = val
        return 'ok'

    def final(self, v, val):
        if self.variant == 'A' and val == 'C' and self.fenced:
            return None
        if self.view != v or self.prep.get(v) != val:
            return None
        if self.lock is not None and self.lock[1] != val:
            return None
        if v in self.fin:
            return 'ok' if self.fin[v] == val else None
        self.fin[v] = val
        self.lock = (v, val)
        return 'ok'

    def new_view(self, v):
        if v <= 0 or v < self.view:
            return None
        if v in self.reported:
            return self.reported[v]
        self.view = v
        self.reported[v] = ('report', self.lock)
        return self.reported[v]

    def fence(self):
        if self.fenced:
            return 'ok'
        if any(val == 'C' for val in self.fin.values()):
            return None
        self.fenced = True
        return 'ok'


class AbsBackend:
    """Collector-side helpers for the abstract witnesses."""
    def __init__(self, variant, n, q):
        self.variant, self.n, self.q = variant, n, q
        self.w = [AbsWitness(variant) for _ in range(n)]

    def handle(self, i, kind, args):
        w = self.w[i]
        if kind == 'PREPARE':
            v, val, vc = args
            return w.prepare(v, val, vc)
        if kind == 'FINAL':
            v, val, _pqc = args
            return w.final(v, val)
        if kind == 'NEWVIEW':
            return w.new_view(args[0])
        if kind == 'FENCE':
            return w.fence()
        raise ValueError(kind)

    def make_pqc(self, v, val, replies):
        return ('pqc', v, val)

    def make_vc(self, v, reports):
        # reports: (witness, report) pairs; as in RealBackend, the first q are used.
        # (Revision 3 read the pair instead of the report; the resulting error
        # would have raised for any locked report, and no run raised.)
        reports = [r for _, r in reports[:self.q]]
        locks = [r[1] for r in reports if r[1] is not None]
        if not locks:
            return (None, -1)
        mx = max(l[0] for l in locks)
        vals = {l[1] for l in locks if l[0] == mx}
        if len(vals) != 1:
            raise RuntimeError('contradictory locks (beyond fault bound)')
        return (vals.pop(), mx)

    def safe_of(self, vc):
        return vc[0]

    @staticmethod
    def vc_locked(vc):
        return vc is not None and vc[1] >= 0

    @staticmethod
    def report_locked(r):
        return r[1] is not None

    def terminal_counts(self):
        h_f = sum(1 for w in self.w if 'C' in w.fin.values())
        h_x = sum(1 for w in self.w if w.fenced)
        return h_f, h_x


class RealBackend:
    """Drives the artifact's witness classes with real signatures."""
    def __init__(self, variant, n, q, f, label):
        sys.path.insert(0, str(ROOT / 'protocol' / 'src'))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from xxx_core import new_txn, signed_event
        from xxxi_core import RecoveryGroup, VERSION
        from xxxii_core import FenceGroup
        self.version = VERSION

        def key(lbl):
            return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(lbl.encode()).digest())
        self.variant, self.n, self.q = variant, n, q
        user, bank = key('race-user'), key('race-bank')
        keys = [key(f'race-w{i}') for i in range(n)]
        cls = FenceGroup if variant == 'A' else RecoveryGroup
        self.g = cls(f, user.public_key(), bank.public_key(), keys=keys)
        tx = new_txn(f'race-{label}', 'synthetic-account', 'synthetic-payee', 700)
        self.txid = tx['txn_id']
        if variant == 'A':
            self.g.register_transaction(tx)
        self.ev = {'C': signed_event('COMMIT', tx, user, bank_key=bank),
                   'R': signed_event('REVOKE', tx, user)}

    def handle(self, i, kind, args):
        node = self.g.nodes[i]
        if kind == 'PREPARE':
            v, val, vc = args
            return node.prepare(self.ev[val], self.txid, v, vc)
        if kind == 'FINAL':
            v, val, pqc = args
            return node.final(self.ev[val], self.txid, pqc)
        if kind == 'NEWVIEW':
            return node.new_view(self.txid, args[0])
        if kind == 'FENCE':
            return node.fence(self.ev['R'], self.txid)
        raise ValueError(kind)

    def make_pqc(self, v, val, replies):
        votes = [{'id': i, 'signature': s} for i, s in replies[:self.q]]
        qc = self.g.prepare_qc(self.ev[val], v, votes)
        assert self.g.check_prepare_qc(qc, self.txid)
        return qc

    def make_vc(self, v, reports):
        return dict(version=self.version,
                    policy_id=self.g.policy_id, target_view=v, reports=[r for _, r in reports[:self.q]])

    @staticmethod
    def vc_locked(vc):
        return vc is not None and any(r['lock'] is not None for r in vc['reports'])

    @staticmethod
    def report_locked(r):
        return r['lock'] is not None

    def safe_of(self, vc):
        e = self.g.safe_value(vc, self.txid, vc['target_view'])
        if e is None:
            return None
        return 'C' if e['kind'] == 'COMMIT' else 'R'

    def terminal_counts(self):
        from xxx_core import shahex, canon
        dc = shahex(canon(self.ev['C']))
        h_f = h_x = 0
        for node in self.g.nodes:
            if node.db.execute("SELECT 1 FROM votes WHERE txid=? AND stage='FINAL' AND digest=?",
                               (self.txid, dc)).fetchone():
                h_f += 1
            if self.variant == 'A' and node.db.execute('SELECT 1 FROM fences WHERE txid=?', (self.txid,)).fetchone():
                h_x += 1
        return h_f, h_x

    def close(self):
        self.g.close()


# --------------------------------------------------------------------------
# Simulation
# --------------------------------------------------------------------------
class Sim:
    def __init__(self, variant, f, delta, base, sigma, rng, backend, tau=None,
                 offline=(), max_views=6, prefer='R', sequenced=False, service=None):
        self.variant, self.f = variant, f
        self.n, self.q = 3 * f + 1, 2 * f + 1
        self.delta, self.base, self.sigma, self.rng = delta, base, sigma, rng
        self.b = backend
        self.tau = tau
        self.offline = set(offline)
        self.max_views = max_views
        self.prefer = prefer
        self.sequenced = sequenced      # one FIFO channel per witness shared by all paths
        self.service = service if service is not None else SERVICE_BY_F[f]
        self.ev = []
        self.seq = 0
        self.chan_last = {}             # request direction, per physical connection
        self.rchan_last = {}            # reply direction, per physical connection
        self.queue = [[] for _ in range(self.n)]
        self.busy = [False] * self.n
        self.signed = [set() for _ in range(self.n)]
        self.locked = [False] * self.n
        self.cbusy = {}                 # collector verification queue
        self.complete = set()
        self.outcome = None
        self.t_out = None
        self.collect = {}
        self.sent_final = set()
        self.view_started = 0
        self.messages = 0

    def push(self, t, kind, payload):
        self.seq += 1
        heapq.heappush(self.ev, (t, self.seq, kind, payload))

    def delay(self, c, i):
        return self.base[c][i] * math.exp(self.rng.gauss(0.0, self.sigma))

    def send(self, t, c, i, kind, args, tag):
        self.messages += 1
        d = self.delay(c, i)
        ch = i if self.sequenced else (c, i)
        # FIFO: never before the previous message on this connection. (Revision 3
        # defaulted to 0.0 here, which moved arrivals of requests sent at negative
        # offsets to time 0.)
        arr = max(t + d, self.chan_last.get(ch, -math.inf) + 1e-6)
        self.chan_last[ch] = arr
        self.push(arr, 'arrive', (c, i, kind, args, tag))

    def broadcast(self, t, c, kind, args, tag):
        for i in range(self.n):
            self.send(t, c, i, kind, args, tag)

    def run(self, horizon=60_000.0):
        self.push(0.0, 'start_exec', None)
        self.push(self.delta, 'start_withdraw', None)
        if self.variant == 'V' and self.tau is not None:
            self.push(max(0.0, self.delta) + self.tau, 'timer', 1)
        while self.ev:
            t, _, kind, p = heapq.heappop(self.ev)
            if t > horizon:
                break
            if self.outcome is not None:
                break
            getattr(self, 'on_' + kind)(t, p)
            if self.outcome is not None:
                break
        if self.outcome is None:
            if self.variant == 'V':
                self.outcome = 'UNDECIDED'
            else:
                h_f, h_x = self.b.terminal_counts()
                self.outcome = ('STALLED' if h_f >= self.f + 1 and h_x >= self.f + 1
                                else 'BLOCKED_OFFLINE' if self.offline else 'UNDECIDED')
        return self.outcome, self.t_out

    # ----------------------------------------------------------- handlers
    def on_start_exec(self, t, _):
        self.broadcast(t, 0, 'PREPARE', (0, 'C', None), ('P', 0, 'C', 0))

    def on_start_withdraw(self, t, _):
        if self.variant == 'A':
            self.broadcast(t, 1, 'FENCE', (), ('FENCE',))
        else:
            self.broadcast(t, 1, 'PREPARE', (0, 'R', None), ('P', 0, 'R', 1))

    def on_arrive(self, t, p):
        c, i, kind, args, tag = p
        if i in self.offline:
            return
        self.queue[i].append((c, kind, args, tag))
        if not self.busy[i]:
            self.start(t, i)

    def cost(self, i, kind, args, new, locked_before):
        V = self.variant
        if kind == 'PREPARE':
            v, val, vc = args
            if new:
                if v == 0:
                    return self.service[f'{V}_PREPARE_{val}']
                return self.service['V_PREPARE_VIEW1_LOCKED' if self.b.vc_locked(vc) else 'V_PREPARE_VIEW1']
            if V == 'A':
                return self.service['A_REFUSED_PREPARE']
            return self.service['V_REFUSED_PREPARE' if v == 0 else 'V_REFUSED_PREPARE_VIEW1']
        if kind == 'FINAL':
            v, val, _ = args
            if new:
                return self.service[f'{V}_FINAL_{val}' if v == 0 else 'V_FINAL_VIEW1']
            return self.service[f'{V}_REFUSED_FINAL']
        if kind == 'FENCE':
            return self.service['A_FENCE' if new else 'A_REFUSED_FENCE']
        if kind == 'NEWVIEW':
            return self.service['V_NEWVIEW_LOCKED' if locked_before else 'V_NEWVIEW']
        raise ValueError(kind)

    def start(self, t, i):
        """Witness i starts its next queued message: run the handler and charge
        the whole-handler time of the path taken (new signature or not)."""
        c, kind, args, tag = self.queue[i].pop(0)
        self.busy[i] = True
        locked_before = self.locked[i]
        r = self.b.handle(i, kind, args)
        stmt = (kind,) + tuple(args[:1]) if kind in ('PREPARE', 'FINAL', 'NEWVIEW') else (kind,)
        new = r is not None and stmt not in self.signed[i]
        if new:
            self.signed[i].add(stmt)
            if kind == 'FINAL':
                self.locked[i] = True
        self.push(t + self.cost(i, kind, args, new, locked_before), 'done', (c, i, r, tag))

    def on_done(self, t, p):
        c, i, r, tag = p
        self.busy[i] = False
        if r is not None:
            d = self.delay(c, i)
            ch = i if self.sequenced else (c, i)
            arr = max(t + d, self.rchan_last.get(ch, -math.inf) + 1e-6)    # FIFO replies
            self.rchan_last[ch] = arr
            self.push(arr, 'reply', (c, i, r, tag))
        if self.queue[i]:
            self.start(t, i)

    def on_reply(self, t, p):
        """A reply reaches its collector, which verifies replies one at a time."""
        c, i, r, tag = p
        if self.outcome is not None or tag in self.complete:
            return
        if tag[0] == 'NV':
            k = 'COLLECTOR_VERIFY_REPORT_LOCKED' if self.b.report_locked(r) else 'COLLECTOR_VERIFY_REPORT'
        else:
            k = 'COLLECTOR_VERIFY_VOTE'
        ck = 'seq' if self.sequenced else c
        done = max(t, self.cbusy.get(ck, -math.inf)) + self.service[k]
        self.cbusy[ck] = done
        self.push(done, 'accept', p)

    def on_accept(self, t, p):
        c, i, r, tag = p
        if self.outcome is not None or tag in self.complete:
            return
        key = tag
        lst = self.collect.setdefault(key, [])
        if any(j == i for j, _ in lst):
            return
        lst.append((i, r))
        if len(lst) != self.q:
            return
        self.complete.add(tag)
        if tag[0] == 'FENCE':
            self.decide(t, 'WITHDRAWN')
        elif tag[0] == 'P':
            _, v, val, coll = tag
            if (v, val) in self.sent_final:
                return
            self.sent_final.add((v, val))
            pqc = self.b.make_pqc(v, val, lst)
            self.broadcast(t, coll, 'FINAL', (v, val, pqc), ('F', v, val, coll))
        elif tag[0] == 'F':
            _, v, val, _ = tag
            self.decide(t, 'EXECUTED' if val == 'C' else 'WITHDRAWN')
        elif tag[0] == 'NV':
            v = tag[1]
            vc = self.b.make_vc(v, lst)
            safe = self.b.safe_of(vc)
            val = safe if safe is not None else self.prefer
            self.broadcast(t, 2, 'PREPARE', (v, val, vc), ('P', v, val, 2))

    def on_timer(self, t, v):
        if self.outcome is not None or v > self.max_views:
            return
        self.view_started = v
        self.broadcast(t, 2, 'NEWVIEW', (v,), ('NV', v))
        self.push(t + self.tau * (2 ** v), 'timer', v + 1)

    def decide(self, t, what):
        if self.outcome is None:
            self.outcome = what
            self.t_out = t


# --------------------------------------------------------------------------
# Profiles and sweeps
# --------------------------------------------------------------------------
def profile(name, n, rng_seed=7):
    """base[c][i]: one-way delay (ms) from collector c (0 bank, 1 payer, 2 recovery
    leader) to witness i."""
    if name == 'LAN':
        b = [[0.25] * n for _ in range(3)]
        return b, 0.35
    if name == 'WAN-colocated':
        r = random.Random(rng_seed + n)
        w = sorted(r.uniform(5.0, 80.0) for _ in range(n))
        return [w[:], w[:], w[:]], 0.15
    if name in ('LAN-sequenced',):
        b = [[0.25] * n for _ in range(3)]
        return b, 0.35
    if name == 'WAN-sequenced':
        r = random.Random(rng_seed + n)
        w = sorted(r.uniform(5.0, 80.0) for _ in range(n))
        return [w[:], w[:], w[:]], 0.15
    if name == 'WAN-payer-near':
        r = random.Random(rng_seed + n)
        w = sorted(r.uniform(5.0, 80.0) for _ in range(n))
        r2 = random.Random(rng_seed + 100 + n)
        near = [r2.uniform(1.0, 5.0) for _ in range(n)]
        return [w[:], near, w[:]], 0.15
    if name == 'WAN-bank-near':
        # Mirror image of WAN-payer-near: the bank's collector is close to every witness.
        r = random.Random(rng_seed + n)
        w = sorted(r.uniform(5.0, 80.0) for _ in range(n))
        r2 = random.Random(rng_seed + 100 + n)
        near = [r2.uniform(1.0, 5.0) for _ in range(n)]
        return [near, w[:], near[:]], 0.15
    if name == 'WAN-split':
        r = random.Random(rng_seed + n)
        w = sorted(r.uniform(5.0, 80.0) for _ in range(n))
        return [w[:], list(reversed(w)), w[:]], 0.15
    raise ValueError(name)


def tau_for(base):
    return 4.0 * max(max(row) for row in base) + 10.0


def sweep(f, prof, variant, deltas, trials, seed, offline=0, scale=1.0):
    n = 3 * f + 1
    base, sigma = profile(prof, n)
    tau = tau_for(base)
    service = {k: v * scale for k, v in SERVICE_BY_F[f].items()}
    rows = []
    for d in deltas:
        rng = random.Random(f'{seed}-{f}-{prof}-{variant}-{d}-{offline}-{scale}')
        cnt = {'EXECUTED': 0, 'WITHDRAWN': 0, 'STALLED': 0, 'BLOCKED_OFFLINE': 0, 'UNDECIDED': 0}
        wd_lat, ex_lat, views, msgs = [], [], 0, []
        for t in range(trials):
            off = set(rng.sample(range(n), offline)) if offline else set()
            s = Sim(variant, f, d, base, sigma, rng, AbsBackend(variant, n, 2 * f + 1), tau=tau, offline=off,
                    sequenced=prof.endswith('sequenced'), service=service)
            out, tt = s.run()
            cnt[out] += 1
            msgs.append(s.messages)
            if out == 'WITHDRAWN':
                wd_lat.append(tt - max(d, 0.0))
            if out == 'EXECUTED':
                ex_lat.append(tt)
            views += int(s.view_started > 0)
        rows.append(dict(f=f, n=n, profile=prof, variant=variant, offline=offline, service_scale=scale,
                         delta_ms=d, trials=trials, p_executed=cnt['EXECUTED'] / trials,
                         p_withdrawn=cnt['WITHDRAWN'] / trials, p_stalled=cnt['STALLED'] / trials,
                         p_blocked_offline=cnt['BLOCKED_OFFLINE'] / trials,
                         p_undecided=cnt['UNDECIDED'] / trials, p_view_change=views / trials,
                         withdraw_latency_median_ms=round(statistics.median(wd_lat), 3) if wd_lat else '',
                         withdraw_latency_p95_ms=round(sorted(wd_lat)[int(0.95 * (len(wd_lat) - 1))], 3) if wd_lat else '',
                         exec_latency_median_ms=round(statistics.median(ex_lat), 3) if ex_lat else '',
                         messages_mean=round(statistics.mean(msgs), 2)))
    return rows


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def cross_validate(f, prof, variant, deltas, trials, seed):
    n, q = 3 * f + 1, 2 * f + 1
    base, sigma = profile(prof, n)
    tau = tau_for(base)
    agree = total = 0
    for d in deltas:
        for t in range(trials):
            s1 = f'{seed}-xv-{f}-{prof}-{variant}-{d}-{t}'
            seq = prof.endswith('sequenced')
            a = Sim(variant, f, d, base, sigma, random.Random(s1), AbsBackend(variant, n, q), tau=tau, sequenced=seq)
            oa = a.run()
            rb = RealBackend(variant, n, q, f, f'{d}-{t}')
            try:
                r = Sim(variant, f, d, base, sigma, random.Random(s1), rb, tau=tau, sequenced=seq)
                orr = r.run()
            finally:
                rb.close()
            total += 1
            agree += int(oa[0] == orr[0] and (oa[1] is None and orr[1] is None or
                                              abs((oa[1] or 0) - (orr[1] or 0)) < 1e-9))
    return dict(f=f, profile=prof, variant=variant, schedules=total, identical=agree)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=Path(__file__).resolve().parent / 'results')
    ap.add_argument('--trials', type=int, default=2000)
    ap.add_argument('--xv-trials', type=int, default=12)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    lan = [round(-1.0 + 0.1 * k, 2) for k in range(0, 46)]
    wan = [float(x) for x in range(-40, 361, 10)]
    # The bank-near window lies before the bank starts, so its grid starts earlier.
    wan_early = [float(x) for x in range(-100, 361, 10)]
    grids = {'LAN': lan, 'LAN-sequenced': lan, 'WAN-colocated': wan, 'WAN-split': wan,
             'WAN-payer-near': wan, 'WAN-bank-near': wan_early, 'WAN-sequenced': wan}
    rows = []
    for f in (1, 2):
        for prof, deltas in grids.items():
            for variant in ('A', 'V'):
                rows += sweep(f, prof, variant, deltas, a.trials, 20261109)
                print(f'done f={f} {prof} {variant}', flush=True)
    # crash-fault sensitivity: f crash-stop witnesses (LAN and WAN-split)
    for f in (1, 2):
        for prof, deltas in (('LAN', grids['LAN'][::3]), ('WAN-split', grids['WAN-split'][::3])):
            for variant in ('A', 'V'):
                rows += sweep(f, prof, variant, deltas, a.trials // 2, 20261110, offline=f)
    # service-time sensitivity: 0.5x and 2x the calibrated medians, per variant;
    # pairing A at one scale with V at the other tests cross-variant differences
    sens_profiles = ('LAN', 'WAN-split', 'WAN-bank-near')
    for scale in (0.5, 2.0):
        for f in (1, 2):
            for prof, deltas in ((p_, grids[p_]) for p_ in sens_profiles):   # full grids: same resolution as x1
                for variant in ('A', 'V'):
                    rows += sweep(f, prof, variant, deltas, a.trials // 2, 20261111, scale=scale)
        print(f'done sensitivity x{scale}', flush=True)
    with (a.out / 'RACE_SWEEP.csv').open('w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    xv = []
    for f in (1, 2):
        for prof, deltas in grids.items():
            for variant in ('A', 'V'):
                xv.append(cross_validate(f, prof, variant, deltas[::4], a.xv_trials, 99))
    summary = dict(service_ms_by_f=SERVICE_BY_F, calibration=str(CALIBRATION.name),
                   trials_per_point=a.trials, cross_validation=xv, windows={}, sensitivity={}, crash={},
                   cross_variant={})

    def window(sub, vsub, trials):
        peak = max(sub, key=lambda r: r['p_stalled'])
        k = round(peak['p_stalled'] * trials)
        win = [r['delta_ms'] for r in sub if r['p_stalled'] >= 0.01]
        return dict(
            peak_stall=peak['p_stalled'], peak_stall_ci95=wilson(k, trials), peak_delta_ms=peak['delta_ms'],
            stall_ge_1pct_from=min(win) if win else None, stall_ge_1pct_to=max(win) if win else None,
            mean_stall_over_grid=round(statistics.mean(r['p_stalled'] for r in sub), 4),
            max_blocked_offline=max(r['p_blocked_offline'] for r in sub),
            a_withdraw_deadline_ms=max((r['delta_ms'] for r in sub if r['p_withdrawn'] >= 0.5), default=None),
            v_withdraw_deadline_ms=max((r['delta_ms'] for r in vsub if r['p_withdrawn'] >= 0.5), default=None),
            a_withdraw_latency_median_at_0=next((r['withdraw_latency_median_ms'] for r in sub if r['delta_ms'] == 0.0), None),
            v_withdraw_latency_median_at_0=next((r['withdraw_latency_median_ms'] for r in vsub if r['delta_ms'] == 0.0), None),
            v_max_undecided=max(r['p_undecided'] for r in vsub),
            v_peak_view_change=max(r['p_view_change'] for r in vsub))

    pick = lambda f, prof, v, off, sc: [r for r in rows if r['f'] == f and r['profile'] == prof and r['variant'] == v
                                         and r['offline'] == off and r['service_scale'] == sc]
    for f in (1, 2):
        for prof in grids:
            summary['windows'][f'f{f}_{prof}'] = window(pick(f, prof, 'A', 0, 1.0), pick(f, prof, 'V', 0, 1.0), a.trials)
        for prof in ('LAN', 'WAN-split'):
            summary['crash'][f'f{f}_{prof}'] = window(pick(f, prof, 'A', f, 1.0), pick(f, prof, 'V', f, 1.0), a.trials // 2)
        for prof in sens_profiles:
            for sc in (0.5, 2.0):
                summary['sensitivity'][f'f{f}_{prof}_x{sc}'] = window(pick(f, prof, 'A', 0, sc), pick(f, prof, 'V', 0, sc),
                                                                      a.trials // 2)
            for sa, sv in ((2.0, 0.5), (0.5, 2.0)):
                summary['cross_variant'][f'f{f}_{prof}_A{sa}_V{sv}'] = window(
                    pick(f, prof, 'A', 0, sa), pick(f, prof, 'V', 0, sv), a.trials // 2)
    (a.out / 'RACE_SUMMARY.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
