"""Multi-process networked benchmark of T, V and A (and A's execution path).

Each witness runs in its own OS process (witness_server.py) with a file-backed
SQLite database in WAL mode with synchronous=FULL. The collector keeps one TCP
connection per witness, broadcasts every phase to all n witnesses in parallel
and assembles a certificate from the first q valid replies, then verifies it
with the artifact's verifier. Network delay is injected at the collector, per
message and per direction: one-way delay = base_i * LogNormal(0, sigma).

Profiles
  LAN       loopback TCP without injected delay
  REGIONAL  base_i ~ U(1, 10) ms per witness, sigma = 0.15
  WAN       base_i ~ U(5, 80) ms per witness, sigma = 0.15 (same draw as the
            race simulation's WAN profiles)

Every reply is verified cryptographically (witness key, policy, transaction,
event digest, stage and view) before it counts towards the quorum; invalid or
duplicate replies are ignored and the collector keeps waiting for the remaining
witnesses. Each connection behaves as a FIFO link: injected delays never let a
later request overtake an earlier one on the same connection, and likewise for
replies. Latency is measured from the first send until the certificate verifies;
all outstanding replies are drained before the next operation. Methods are run
in shuffled order within every repetition (paired design). Regional and WAN
results use three independent witness placements per committee size.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import math
import os
import random
import shutil
import statistics
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))
sys.path.insert(0, str(HERE))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from xxx_core import new_txn, signed_event, CERT_VERSION, canon, shahex, unb64, vote_message  # noqa: E402
from xxxi_core import msg  # noqa: E402
from xxxii_core import FENCE_VERSION, fence_signable  # noqa: E402
from witness_server import build  # noqa: E402


class Conn:
    def __init__(self):
        self.rid = 0
        self.pending = {}
        self.bytes = 0
        self.send_at = 0.0      # FIFO link: latest scheduled delivery of a request
        self.recv_at = 0.0      # FIFO link: latest scheduled delivery of a reply
        self.closed = None      # exception that ended the connection, if any

    async def open(self, port):
        for _ in range(200):
            try:
                self.r, self.w = await asyncio.open_connection('127.0.0.1', port)
                break
            except OSError:
                await asyncio.sleep(0.05)
        self.task = asyncio.create_task(self.reader())

    async def reader(self):
        reason = ConnectionError('connection closed')
        try:
            while True:
                (ln,) = struct.unpack('>I', await self.r.readexactly(4))
                body = await self.r.readexactly(ln)
                self.bytes += 4 + ln
                resp = json.loads(body)
                # Replies are matched by request id, so a late reply to an earlier
                # operation can never be counted for a later one.
                fut = self.pending.pop(resp['rid'], None)
                if fut is not None and not fut.done():
                    fut.set_result(resp)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
            reason = ConnectionError(f'connection lost: {type(e).__name__}')
        except asyncio.CancelledError:
            reason = ConnectionError('connection closed by collector')
        finally:
            # Fail every outstanding request instead of leaving it pending forever.
            self.closed = reason
            for fut in self.pending.values():
                if not fut.done():
                    fut.set_exception(reason)
            self.pending.clear()

    async def request(self, obj):
        if self.closed is not None:
            raise self.closed
        self.rid += 1
        rid = self.rid
        obj = dict(obj, rid=rid)
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        try:
            out = json.dumps(obj, separators=(',', ':')).encode()
            self.bytes += 4 + len(out)
            self.w.write(struct.pack('>I', len(out)) + out)
            await self.w.drain()
            return await fut
        finally:
            self.pending.pop(rid, None)    # also on cancellation: no stale entries

    async def close(self):
        self.task.cancel()
        self.w.close()


class Cluster:
    def __init__(self, variant, f, seed, workdir, port0):
        self.variant, self.f, self.seed = variant, f, seed
        self.n, self.q = 3 * f + 1, 2 * f + 1
        self.dir = Path(workdir) / variant
        self.port0 = port0
        self.procs, self.conns = [], []

    async def start(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        for i in range(self.n):
            p = await asyncio.create_subprocess_exec(
                sys.executable, str(HERE / 'witness_server.py'), '--variant', self.variant,
                '--f', str(self.f), '--wid', str(i), '--port', str(self.port0 + i),
                '--seed', self.seed, '--db', str(self.dir / f'w{i}.db'),
                stdout=asyncio.subprocess.PIPE)
            self.procs.append(p)
        for p in self.procs:
            line = await p.stdout.readline()
            assert line.strip() == b'READY', line
        for i in range(self.n):
            c = Conn()
            await c.open(self.port0 + i)
            self.conns.append(c)
        # local verifier replica (public keys only are used for checking)
        self.g, _, self.user, self.bank = build(self.variant, self.f, 0, self.seed, ':memory:')

    async def stop(self):
        for c in self.conns:
            await c.close()
        for p in self.procs:
            if p.returncode is None:
                try:
                    p.terminate()
                except ProcessLookupError:     # already exited
                    pass
        for p in self.procs:
            await p.wait()

    def bytes(self):
        return sum(c.bytes for c in self.conns)


class Net:
    def __init__(self, profile, n, rng, placement=0):
        self.rng = rng
        self.profile = profile
        self.placement = placement
        if profile == 'LAN':
            self.base, self.sigma = [0.0] * n, 0.0
        elif profile == 'REGIONAL':
            r = random.Random(17 + n + 1000 * placement)
            self.base, self.sigma = sorted(r.uniform(1.0, 10.0) for _ in range(n)), 0.15
        elif profile == 'WAN':
            r = random.Random(7 + n + 1000 * placement)
            self.base, self.sigma = sorted(r.uniform(5.0, 80.0) for _ in range(n)), 0.15
        else:
            raise ValueError(profile)

    def d(self, i):
        b = self.base[i]
        return 0.0 if b == 0 else b * math.exp(self.rng.gauss(0.0, self.sigma)) / 1000.0


async def phase(cl, net, reqs, valid, background, timeout=None):
    """Broadcast reqs[i] to every witness over FIFO links and return
    (replies, status): the first q replies that pass ``valid(i, resp)`` from
    distinct witnesses and status 'OK', or (None, 'NO_QUORUM') when every
    witness has answered or failed without q valid replies, or (None, 'TIMEOUT')
    after ``timeout`` seconds (default: ``cl.phase_timeout`` or 60 s). The
    per-witness tasks are appended to ``background``; the caller ends them with
    ``drain``, which never waits longer than its own bound."""
    if timeout is None:
        timeout = getattr(cl, 'phase_timeout', 60.0)
    loop = asyncio.get_running_loop()
    done = asyncio.Event()
    got, signers = [], set()

    async def one(i):
        conn = cl.conns[i]
        d_in = net.d(i)
        now = loop.time()
        if d_in:
            target = max(now + d_in, conn.send_at + 1e-6)
        else:   # zero delay: still strictly after an earlier request that is still waiting
            target = conn.send_at + 1e-6 if conn.send_at > now else now
        conn.send_at = target
        if target > loop.time():
            await asyncio.sleep(target - loop.time())
        try:
            resp = await conn.request(reqs[i])
        except (ConnectionError, asyncio.IncompleteReadError):
            return
        d_out = net.d(i)
        now = loop.time()
        if d_out:
            target = max(now + d_out, conn.recv_at + 1e-6)
        else:
            target = conn.recv_at + 1e-6 if conn.recv_at > now else now
        conn.recv_at = target
        if target > loop.time():
            await asyncio.sleep(target - loop.time())
        if done.is_set() or i in signers:
            return
        try:
            ok = valid(i, resp)
        except Exception:                        # malformed reply never counts
            ok = False
        if ok:
            signers.add(i)
            got.append((i, resp))
            if len(got) >= cl.q:
                done.set()

    tasks = [asyncio.create_task(one(i)) for i in range(cl.n)]
    background.extend(tasks)
    waiter = asyncio.create_task(done.wait())
    everyone = asyncio.gather(*tasks, return_exceptions=True)
    finished, _ = await asyncio.wait([waiter, everyone], timeout=timeout,
                                     return_when=asyncio.FIRST_COMPLETED)
    waiter.cancel()
    # The per-witness tasks keep running; the caller drains them within a bound.
    if len(got) >= cl.q:
        return list(got[:cl.q]), 'OK'
    return None, ('NO_QUORUM' if everyone in finished else 'TIMEOUT')


async def drain(background, timeout=1.0):
    """Wait at most ``timeout`` seconds for the outstanding per-witness tasks of
    an operation, then cancel the rest. Returns (completed, cancelled). The
    certificate an operation obtained is independent of this cleanup."""
    pending = [t for t in background if not t.done()]
    background.clear()
    if not pending:
        return 0, 0
    done, still = await asyncio.wait(pending, timeout=timeout)
    for t in still:
        t.cancel()
    if still:
        await asyncio.wait(still)
    return len(done), len(still)


def _verifies(pub, sig, message):
    try:
        pub.verify(unb64(sig), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def vote_validator(cl, stage, event, view=0):
    """Reply validator bound to one statement: witness key, policy, transaction,
    event digest, stage and view."""
    txid = event['tx']['txn_id']
    if cl.variant == 'T':
        m = vote_message(cl.g.policy_id, event)
        pubs = cl.g.pub
    elif stage == 'FENCE':
        m = fence_signable(cl.g.policy_id, txid, event)
        pubs = cl.g.pubs
    else:
        m = msg(stage, cl.g.policy_id, txid, view, shahex(canon(event)))
        pubs = cl.g.pubs

    def valid(i, resp):
        sig = resp.get('sig') if isinstance(resp, dict) else None
        return isinstance(sig, str) and i in pubs and _verifies(pubs[i], sig, m)
    return valid


class CollectorError(Exception):
    pass


async def op_T(cl, net, tx, bg):
    ev = signed_event('REVOKE', tx, cl.user)
    got, st = await phase(cl, net, [{'op': 'VOTE', 'event': ev}] * cl.n, vote_validator(cl, 'VOTE', ev), bg)
    if st != 'OK':
        raise CollectorError(st)
    cert = dict(version=CERT_VERSION, policy_id=cl.g.policy_id, event=ev,
                votes=[{'id': i, 'sig': r['sig']} for i, r in got])
    if not cl.g.verify(cert, cl.user.public_key()):
        raise CollectorError('INVALID_CERTIFICATE')
    return cert, 1


async def two_phase(cl, net, ev, bg):
    txid = ev['tx']['txn_id']
    got, st = await phase(cl, net, [{'op': 'PREPARE', 'event': ev, 'txid': txid, 'view': 0}] * cl.n,
                          vote_validator(cl, 'PREPARE', ev), bg)
    if st != 'OK':
        raise CollectorError('PREPARE_' + st)
    pqc = cl.g.prepare_qc(ev, 0, [{'id': i, 'signature': r['sig']} for i, r in got])
    got, st = await phase(cl, net, [{'op': 'FINAL', 'event': ev, 'txid': txid, 'pqc': pqc}] * cl.n,
                          vote_validator(cl, 'FINAL', ev), bg)
    if st != 'OK':
        raise CollectorError('FINAL_' + st)
    cert = cl.g.final_qc(ev, 0, pqc, [{'id': i, 'signature': r['sig']} for i, r in got])
    if not cl.g.check_final(cert, txid):
        raise CollectorError('INVALID_CERTIFICATE')
    return cert, 2


async def op_V(cl, net, tx, bg):
    return await two_phase(cl, net, signed_event('REVOKE', tx, cl.user), bg)


async def op_A(cl, net, tx, bg):
    ev = signed_event('REVOKE', tx, cl.user)
    txid = tx['txn_id']
    got, st = await phase(cl, net, [{'op': 'FENCE', 'event': ev, 'txid': txid}] * cl.n,
                          vote_validator(cl, 'FENCE', ev), bg)
    if st != 'OK':
        raise CollectorError(st)
    cert = dict(version=FENCE_VERSION, policy_id=cl.g.policy_id, event=ev,
                votes=[{'id': i, 'signature': r['sig']} for i, r in got])
    if not cl.g.check_fence(cert, txid):
        raise CollectorError('INVALID_CERTIFICATE')
    return cert, 1


async def op_A_exec(cl, net, tx, bg):
    return await two_phase(cl, net, signed_event('COMMIT', tx, cl.user, bank_key=cl.bank), bg)


async def register(cl, tx):
    cl.g.register_transaction(tx)
    await asyncio.gather(*(c.request({'op': 'REGISTER', 'tx': tx}) for c in cl.conns))


DRAIN_TIMEOUT = 5.0   # bound on waiting for replies after an operation ends (s)

METHODS = {'T': ('T', op_T), 'V': ('V', op_V), 'A': ('A', op_A), 'A_EXEC': ('A', op_A_exec)}


async def latency_run(f, profile, reps, seed, workdir, port0):
    n = 3 * f + 1
    clusters = {}
    rows = []
    placements = (0,) if profile == 'LAN' else (0, 1, 2)
    per = max(1, reps // len(placements))
    try:
        for k, v in enumerate(('T', 'V', 'A')):
            cl = Cluster(v, f, f'{seed}-{f}', workdir, port0 + 100 * k)
            await cl.start()
            clusters[v] = cl
        rng = random.Random(f'{seed}-{f}-{profile}')
        for pl in placements:
            net = Net(profile, n, rng, placement=pl)
            # warm-up (not recorded)
            for w in range(5 if pl == 0 else 2):
                for m in METHODS:
                    variant, fn = METHODS[m]
                    tx = new_txn(f'warm-{profile}-{f}-{pl}-{w}-{m}', 'synthetic-account', 'synthetic-payee', 100)
                    if variant == 'A':
                        await register(clusters[variant], tx)
                    bg = []
                    await fn(clusters[variant], net, tx, bg)
                    await drain(bg, DRAIN_TIMEOUT)
            for r in range(per):
                order = list(METHODS)
                rng.shuffle(order)
                for m in order:
                    variant, fn = METHODS[m]
                    cl = clusters[variant]
                    tx = new_txn(f'{profile}-{f}-{pl}-{r}-{m}', 'synthetic-account', 'synthetic-payee', 4700)
                    if variant == 'A':
                        await register(cl, tx)
                    b0 = cl.bytes()
                    bg = []
                    t0 = time.perf_counter()
                    try:
                        cert, phases = await fn(cl, net, tx, bg)
                        status = 'OK'
                    except CollectorError as e:
                        cert, phases, status = None, 0, str(e)
                    ms = (time.perf_counter() - t0) * 1000.0
                    _, cancelled = await drain(bg, DRAIN_TIMEOUT)
                    rows.append(dict(f=f, n=n, profile=profile, placement=pl, rep=r,
                                     method=m, status=status, latency_ms=round(ms, 4),
                                     replies_cancelled=cancelled,
                                     phases=phases, messages=2 * n * phases, wire_bytes=cl.bytes() - b0,
                                     certificate_bytes=len(canon(cert)) if cert else 0))
    finally:
        for cl in clusters.values():
            await cl.stop()
    return rows


async def throughput_run(f, method, conc, total, seed, workdir, port0, run=0):
    """Closed loop: `conc` workers complete `total` operations in total on loopback
    TCP. Transactions are registered before the clock starts (trusted setup step);
    each worker drains the outstanding replies of an operation before starting
    the next, and that drain time is inside the measured interval."""
    variant, fn = METHODS[method]
    cl = Cluster(variant, f, f'{seed}-tp-{f}-{method}-{conc}-{run}', workdir, port0)
    await cl.start()
    net = Net('LAN', cl.n, random.Random(1))
    txs = [new_txn(f'tp-{f}-{method}-{conc}-{run}-{k}', 'synthetic-account', 'synthetic-payee', 10)
           for k in range(total)]
    lat = []
    failures = cancelled = 0
    try:
        if variant == 'A':
            for tx in txs:
                await register(cl, tx)
        queue = list(reversed(txs))

        async def worker():
            nonlocal failures, cancelled
            while queue:
                tx = queue.pop()
                bg = []
                t0 = time.perf_counter()
                try:
                    await fn(cl, net, tx, bg)
                    lat.append((time.perf_counter() - t0) * 1000.0)
                except CollectorError:
                    failures += 1
                _, c = await drain(bg, DRAIN_TIMEOUT)
                cancelled += c
        t0 = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(conc)))
        el = time.perf_counter() - t0
    finally:
        await cl.stop()
    return dict(f=f, n=cl.n, method=method, concurrency=conc, run=run, seconds=round(el, 3),
                completed=len(lat), failures=failures, replies_cancelled=cancelled,
                per_second=round(len(lat) / el, 2),
                latency_median_ms=round(statistics.median(lat), 3),
                latency_p95_ms=round(sorted(lat)[int(0.95 * (len(lat) - 1))], 3))


def _pct(x, p):
    x = sorted(x)
    return x[int(p * (len(x) - 1))]


def summarize(rows, tp):
    out = {}
    ok = [r for r in rows if r['status'] == 'OK']
    for key in sorted({(r['profile'], r['n']) for r in ok}):
        prof, n = key
        sub = [r for r in ok if r['profile'] == prof and r['n'] == n]
        d = {}
        for m in METHODS:
            x = [r['latency_ms'] for r in sub if r['method'] == m]
            d[m] = dict(reps=len(x), median_ms=round(statistics.median(x), 3), p95_ms=round(_pct(x, 0.95), 3),
                        p99_ms=round(_pct(x, 0.99), 3) if len(x) >= 100 else None,
                        wire_bytes_median=statistics.median(r['wire_bytes'] for r in sub if r['method'] == m),
                        certificate_bytes_median=statistics.median(r['certificate_bytes'] for r in sub if r['method'] == m))
        idx = {(r['placement'], r['rep'], r['method']): r['latency_ms'] for r in sub}
        pairs = sorted({(r['placement'], r['rep']) for r in sub})
        pairs = [k for k in pairs if (k[0], k[1], 'A') in idx and (k[0], k[1], 'V') in idx]
        diff = [idx[(p, k, 'A')] - idx[(p, k, 'V')] for p, k in pairs]
        rng = random.Random(4242 + n)
        boot = sorted(statistics.mean(rng.choices(diff, k=len(diff))) for _ in range(4000))
        d['paired_A_minus_V_ms'] = dict(mean=round(statistics.mean(diff), 3),
                                        ci95=[round(boot[99], 3), round(boot[3899], 3)])
        d['median_ratio_A_over_V'] = round(statistics.median(idx[(p, k, 'A')] / idx[(p, k, 'V')] for p, k in pairs), 4)
        per_pl = {}
        for pl in sorted({r['placement'] for r in sub}):
            a = [r['latency_ms'] for r in sub if r['placement'] == pl and r['method'] == 'A']
            v = [r['latency_ms'] for r in sub if r['placement'] == pl and r['method'] == 'V']
            per_pl[str(pl)] = round(statistics.median(a) / statistics.median(v), 4)
        d['median_ratio_by_placement'] = per_pl
        out[f'{prof}_n{n}'] = d
    agg = []
    for key in sorted({(r['n'], r['method'], r['concurrency']) for r in tp}):
        runs = [r['per_second'] for r in tp if (r['n'], r['method'], r['concurrency']) == key]
        mean = statistics.mean(runs)
        sd = statistics.stdev(runs) if len(runs) > 1 else 0.0
        tcrit = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365}.get(len(runs), 1.96)
        half = tcrit * sd / math.sqrt(len(runs)) if len(runs) > 1 else 0.0
        agg.append(dict(n=key[0], method=key[1], concurrency=key[2], runs=len(runs),
                        per_second_mean=round(mean, 2), per_second_ci95=[round(mean - half, 2), round(mean + half, 2)],
                        latency_median_ms_mean=round(statistics.mean(
                            r['latency_median_ms'] for r in tp if (r['n'], r['method'], r['concurrency']) == key), 3)))
    return dict(latency=out, throughput=agg, status_counts={
        st: sum(1 for r in rows if r['status'] == st) for st in sorted({r['status'] for r in rows})},
        replies_cancelled_after_drain=sum(r.get('replies_cancelled', 0) for r in rows)
        + sum(r.get('replies_cancelled', 0) for r in tp))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'network' / 'results')
    ap.add_argument('--fs', default='1,2,3,4,5')
    ap.add_argument('--reps', default='LAN:300,REGIONAL:150,WAN:60')
    ap.add_argument('--tp-ops', type=int, default=400, help='operations per throughput run (total, all workers)')
    ap.add_argument('--tp-runs', type=int, default=5, help='independent throughput runs per configuration')
    ap.add_argument('--skip-throughput', action='store_true')
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    reps = {k: int(v) for k, v in (x.split(':') for x in a.reps.split(','))}
    fs = [int(x) for x in a.fs.split(',')]
    work = Path(tempfile.mkdtemp(prefix='wq-net-', dir=os.environ.get('WQ_TMP')))
    rows, tp = [], []
    try:
        for prof, r in reps.items():
            for f in fs:
                rows += asyncio.run(latency_run(f, prof, r, 'net', work / f'{prof}-{f}', 21000))
                print(f'latency {prof} f={f} done', flush=True)
        if not a.skip_throughput:
            for f in (1, 2):
                for m in ('T', 'V', 'A'):
                    for conc in (1, 4, 16):
                        for run in range(a.tp_runs):
                            tp.append(asyncio.run(throughput_run(f, m, conc, a.tp_ops, 'net',
                                                                 work / f'tp-{f}-{m}-{conc}-{run}', 23000, run)))
                            print(json.dumps(tp[-1]), flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with (a.out / 'NET_LATENCY.csv').open('w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    if tp:
        with (a.out / 'NET_THROUGHPUT.csv').open('w', newline='') as fh:
            w = csv.DictWriter(fh, fieldnames=list(tp[0]))
            w.writeheader()
            w.writerows(tp)
    import platform, sqlite3, cryptography
    s = summarize(rows, tp)
    s['environment'] = dict(python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                            cryptography=cryptography.__version__, cpus=os.cpu_count(),
                            platform=platform.platform())
    (a.out / 'NET_SUMMARY.json').write_text(json.dumps(s, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(s['latency'], indent=1)[:3000])


if __name__ == '__main__':
    main()
