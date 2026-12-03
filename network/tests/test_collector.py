"""Collector regression tests (no processes): reply validation, FIFO links, status."""
import asyncio
import hashlib
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / 'src'
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))
sys.path.insert(0, str(HERE))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import new_txn, signed_event, shahex, canon, b64  # noqa: E402
from xxxi_core import msg  # noqa: E402
from xxxii_core import FenceGroup  # noqa: E402
import net_bench as nb  # noqa: E402


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


class FakeConn:
    def __init__(self, reply, delay, log):
        self.reply, self.delay, self.log = reply, delay, log
        self.send_at = self.recv_at = 0.0

    async def request(self, req):
        self.log.append((asyncio.get_running_loop().time(), req.get('tag')))
        if self.reply is None:                      # silent witness
            await asyncio.sleep(3600)
        await asyncio.sleep(self.delay)
        return self.reply


class FakeNet:
    def __init__(self, delays=None):
        self.delays = list(delays or [])

    def d(self, i):
        return self.delays.pop(0) if self.delays else 0.0


class Cl:
    def __init__(self, conns, q, g=None, variant='A'):
        self.conns, self.n, self.q, self.g, self.variant = conns, len(conns), q, g, variant


class CollectorTest(unittest.TestCase):
    def test_fastest_invalid_reply_does_not_enter_quorum(self):
        log = []
        conns = [FakeConn({'sig': 'bad'}, 0.0, log)] + [FakeConn({'sig': f'good{i}'}, 0.01 * i, log) for i in (1, 2, 3)]
        valid = lambda i, r: r['sig'] == f'good{i}'
        got, st = asyncio.run(nb.phase(Cl(conns, 3), FakeNet(), [{}] * 4, valid, []))
        self.assertEqual(st, 'OK')
        self.assertEqual(sorted(i for i, _ in got), [1, 2, 3])

    def test_real_signature_checks_reject_wrong_statement(self):
        user, bank = key('nc-user'), key('nc-bank')
        keys = [key(f'nc-w{i}') for i in range(4)]
        g = FenceGroup(1, user.public_key(), bank.public_key(), keys=keys)
        try:
            tx = new_txn('NC-1', 'synthetic-account', 'synthetic-payee', 10)
            g.register_transaction(tx)
            ev = signed_event('COMMIT', tx, user, bank_key=bank)
            d = shahex(canon(ev))
            good = lambda i: b64(keys[i].sign(msg('PREPARE', g.policy_id, 'NC-1', 0, d)))
            wrong_tx = b64(keys[0].sign(msg('PREPARE', g.policy_id, 'OTHER', 0, d)))
            wrong_view = b64(keys[1].sign(msg('PREPARE', g.policy_id, 'NC-1', 1, d)))
            wrong_key = b64(keys[3].sign(msg('PREPARE', g.policy_id, 'NC-1', 0, d)))
            wrong_stage = b64(keys[3].sign(msg('FINAL', g.policy_id, 'NC-1', 0, d)))
            log = []
            # witnesses 0,1,2 answer first with bad signatures; honest answers come later
            replies = [({'sig': wrong_tx}, 0.0), ({'sig': wrong_view}, 0.0), ({'sig': wrong_key}, 0.0),
                       ({'sig': good(3)}, 0.02)]
            cl = Cl([FakeConn(r, dl, log) for r, dl in replies], 3, g, 'A')
            got, st = asyncio.run(nb.phase(cl, FakeNet(), [{}] * 4, nb.vote_validator(cl, 'PREPARE', ev), [], timeout=0.3))
            self.assertEqual(st, 'NO_QUORUM')
            replies = [({'sig': good(0)}, 0.03), ({'sig': wrong_stage}, 0.0), ({'sig': good(2)}, 0.02),
                       ({'sig': good(3)}, 0.01)]
            cl = Cl([FakeConn(r, dl, log) for r, dl in replies], 3, g, 'A')
            got, st = asyncio.run(nb.phase(cl, FakeNet(), [{}] * 4, nb.vote_validator(cl, 'PREPARE', ev), []))
            self.assertEqual(st, 'OK')
            self.assertEqual(sorted(i for i, _ in got), [0, 2, 3])
        finally:
            g.close()

    def test_silent_witnesses_yield_timeout_status(self):
        log = []
        conns = [FakeConn(None, 0, log), FakeConn(None, 0, log), FakeConn({'sig': 'good2'}, 0, log),
                 FakeConn({'sig': 'good3'}, 0, log)]
        valid = lambda i, r: r['sig'] == f'good{i}'

        async def go():
            bg = []
            out = await nb.phase(Cl(conns, 3), FakeNet(), [{}] * 4, valid, bg, timeout=0.2)
            for t in bg:
                t.cancel()
            return out
        got, st = asyncio.run(go())
        self.assertIsNone(got)
        self.assertEqual(st, 'TIMEOUT')

    def test_fifo_link_preserves_request_order(self):
        log = []
        conn = FakeConn({'sig': 'good0'}, 0.0, log)
        cl = Cl([conn], 1)

        async def go():
            net = FakeNet([0.05, 0.0, 0.0, 0.0])          # first request delayed, second not
            valid = lambda i, r: True
            a = asyncio.create_task(nb.phase(cl, net, [{'tag': 'first'}], valid, []))
            await asyncio.sleep(0.005)                     # first request scheduled (sleeping 50 ms)
            b = asyncio.create_task(nb.phase(cl, net, [{'tag': 'second'}], valid, []))
            await asyncio.gather(a, b)
        asyncio.run(go())
        self.assertEqual([tag for _, tag in log], ['first', 'second'])



class ProcessCollectorTest(unittest.TestCase):
    """Whole operation -> cleanup -> next operation against real witness processes.
    A silent witness is a stopped process (SIGSTOP): its TCP connection stays open
    but it never answers. A lost witness is a killed process (SIGKILL)."""

    def run_cluster(self, scenario):
        import os
        import signal
        import tempfile
        import time as _time

        async def main(work):
            cl = nb.Cluster('A', 1, 'proc-test', work, 25300)
            await cl.start()
            try:
                return await scenario(cl, os, signal, _time)
            finally:
                for p in cl.procs:
                    try:
                        os.kill(p.pid, signal.SIGCONT)
                    except ProcessLookupError:
                        pass
                await cl.stop()
        with tempfile.TemporaryDirectory() as d:
            return asyncio.run(main(d))

    def test_one_silent_witness_certificate_cleanup_and_next_operation(self):
        async def scenario(cl, os, signal, _time):
            net = nb.Net('LAN', cl.n, __import__('random').Random(1))
            txs = [new_txn(f'PC-1-{k}', 'synthetic-account', 'synthetic-payee', 10) for k in range(3)]
            for tx in txs[:2]:
                await nb.register(cl, tx)
            os.kill(cl.procs[3].pid, signal.SIGSTOP)
            out = []
            for tx in txs[:2]:
                bg = []
                cert, _ = await nb.op_A(cl, net, tx, bg)
                self.assertTrue(cl.g.check_fence(cert, tx['txn_id']))
                t0 = _time.perf_counter()
                done, cancelled = await nb.drain(bg, 0.3)
                out.append((done, cancelled, _time.perf_counter() - t0))
                self.assertEqual(cl.conns[3].pending, {})          # no stale request left
            os.kill(cl.procs[3].pid, signal.SIGCONT)               # late replies now arrive
            await nb.register(cl, txs[2])
            bg = []
            cert, _ = await nb.op_A(cl, net, txs[2], bg)
            self.assertTrue(cl.g.check_fence(cert, txs[2]['txn_id']))
            self.assertEqual({v['id'] for v in cert['votes']} <= set(range(4)), True)
            await nb.drain(bg, 2.0)
            return out
        out = self.run_cluster(scenario)
        for done, cancelled, secs in out:
            self.assertEqual(cancelled, 1)
            self.assertLess(secs, 1.0)

    def test_two_silent_witnesses_time_out_within_bound(self):
        async def scenario(cl, os, signal, _time):
            net = nb.Net('LAN', cl.n, __import__('random').Random(1))
            tx = new_txn('PC-2', 'synthetic-account', 'synthetic-payee', 10)
            await nb.register(cl, tx)
            for i in (2, 3):
                os.kill(cl.procs[i].pid, signal.SIGSTOP)
            cl.phase_timeout = 0.5
            bg = []
            t0 = _time.perf_counter()
            with self.assertRaises(nb.CollectorError) as e:
                await nb.op_A(cl, net, tx, bg)
            _, cancelled = await nb.drain(bg, 0.2)
            return str(e.exception), cancelled, _time.perf_counter() - t0
        status, cancelled, secs = self.run_cluster(scenario)
        self.assertEqual(status, 'TIMEOUT')
        self.assertEqual(cancelled, 2)
        self.assertLess(secs, 2.0)

    def test_lost_connections_fail_fast_with_no_quorum(self):
        async def scenario(cl, os, signal, _time):
            net = nb.Net('LAN', cl.n, __import__('random').Random(1))
            tx = new_txn('PC-3', 'synthetic-account', 'synthetic-payee', 10)
            await nb.register(cl, tx)
            for i in (2, 3):
                os.kill(cl.procs[i].pid, signal.SIGKILL)
                await cl.procs[i].wait()
            cl.phase_timeout = 30.0
            bg = []
            t0 = _time.perf_counter()
            with self.assertRaises(nb.CollectorError) as e:
                await nb.op_A(cl, net, tx, bg)
            await nb.drain(bg, 0.2)
            return str(e.exception), _time.perf_counter() - t0
        status, secs = self.run_cluster(scenario)
        self.assertEqual(status, 'NO_QUORUM')
        self.assertLess(secs, 5.0)


if __name__ == '__main__':
    unittest.main()
