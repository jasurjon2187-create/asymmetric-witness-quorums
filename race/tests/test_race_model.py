"""Regression tests for the race simulator's channel and time model."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import race_des as rd  # noqa: E402


def sim(variant='A', f=1, sequenced=False, base=None, service=None):
    n = 3 * f + 1
    base = base or [[1.0] * n for _ in range(3)]
    return rd.Sim(variant, f, 0.0, base, 0.0, random.Random(1), rd.AbsBackend(variant, n, 2 * f + 1),
                  tau=None, sequenced=sequenced, service=service)


def reply_events(s):
    return sorted((t, p[0], p[1], p[3]) for t, _, kind, p in s.ev if kind == 'reply')


class ReplyFifoTest(unittest.TestCase):
    def test_replies_on_one_connection_stay_in_order(self):
        # Reviewer's diagnostic: first reply drawn with 100 ms, the next with 2 ms
        # on the same connection; the second must not overtake the first.
        s = sim()
        delays = iter([100.0, 2.0])
        s.delay = lambda c, i: next(delays)
        s.on_done(1.0, (0, 0, 'ok', ('P', 0, 'C', 0)))
        s.on_done(2.0, (0, 0, 'ok', ('F', 0, 'C', 0)))
        ev = reply_events(s)
        self.assertEqual([e[3][0] for e in ev], ['P', 'F'])
        self.assertGreater(ev[1][0], ev[0][0])

    def test_independent_connections_do_not_block_each_other(self):
        s = sim()
        delays = iter([100.0, 2.0])
        s.delay = lambda c, i: next(delays)
        s.on_done(1.0, (0, 0, 'ok', ('P', 0, 'C', 0)))      # bank's connection
        s.on_done(2.0, (1, 0, 'ok', ('FENCE',)))            # payer's connection
        ev = reply_events(s)
        self.assertEqual(ev[0][3], ('FENCE',))
        self.assertAlmostEqual(ev[0][0], 4.0)

    def test_sequenced_collectors_share_one_connection(self):
        s = sim(sequenced=True)
        delays = iter([100.0, 2.0])
        s.delay = lambda c, i: next(delays)
        s.on_done(1.0, (0, 0, 'ok', ('P', 0, 'C', 0)))
        s.on_done(2.0, (1, 0, 'ok', ('FENCE',)))
        ev = reply_events(s)
        self.assertEqual([e[3][0] for e in ev], ['P', 'FENCE'])


class TimeModelTest(unittest.TestCase):
    def service(self):
        keys = rd.SERVICE_BY_F[1]
        # distinct powers of two expose any double counting
        return {k: float(2 ** j) / 1024 for j, k in enumerate(sorted(keys))}

    def test_whole_handler_and_sequential_collector_verification(self):
        svc = self.service()
        n, q = 4, 3
        s = rd.Sim('A', 1, -50.0, [[0.0] * n for _ in range(3)], 0.0, random.Random(1),
                   rd.AbsBackend('A', n, q), tau=None, service=svc)
        out, t = s.run()
        self.assertEqual(out, 'WITHDRAWN')
        expect = -50.0 + svc['A_FENCE'] + q * svc['COLLECTOR_VERIFY_VOTE']
        self.assertAlmostEqual(t, expect, places=9)

    def test_refused_requests_use_refusal_cost(self):
        svc = self.service()
        s = sim(service=svc)
        s.b.w[0].fenced = True
        s.on_arrive(0.0, (0, 0, 'PREPARE', (0, 'C', None), ('P', 0, 'C', 0)))
        done = [t for t, _, kind, _ in s.ev if kind == 'done']
        self.assertEqual(done, [svc['A_REFUSED_PREPARE']])

    def test_v_paths_have_their_own_costs(self):
        svc = self.service()
        s = sim('V', service=svc)
        s.on_arrive(0.0, (1, 0, 'PREPARE', (0, 'R', None), ('P', 0, 'R', 1)))
        s.on_arrive(0.0, (0, 1, 'PREPARE', (0, 'C', None), ('P', 0, 'C', 0)))
        done = sorted(t for t, _, kind, _ in s.ev if kind == 'done')
        self.assertEqual(done, sorted([svc['V_PREPARE_R'], svc['V_PREPARE_C']]))

    def test_calibration_covers_every_cost_key(self):
        needed = {'A_PREPARE_C', 'A_FINAL_C', 'A_FENCE', 'A_REFUSED_PREPARE', 'A_REFUSED_FINAL',
                  'A_REFUSED_FENCE', 'V_PREPARE_C', 'V_PREPARE_R', 'V_FINAL_C', 'V_FINAL_R',
                  'V_REFUSED_PREPARE', 'V_REFUSED_FINAL', 'V_NEWVIEW', 'V_NEWVIEW_LOCKED',
                  'V_PREPARE_VIEW1', 'V_PREPARE_VIEW1_LOCKED', 'V_REFUSED_PREPARE_VIEW1',
                  'V_FINAL_VIEW1', 'COLLECTOR_VERIFY_VOTE', 'COLLECTOR_VERIFY_REPORT',
                  'COLLECTOR_VERIFY_REPORT_LOCKED'}
        for f in (1, 2):
            self.assertLessEqual(needed, set(rd.SERVICE_BY_F[f]))


class ReplayTest(unittest.TestCase):
    def test_abstract_and_real_witnesses_agree_on_sampled_schedules(self):
        for prof, variant in (('LAN', 'A'), ('LAN', 'V'), ('WAN-split', 'A'), ('WAN-split', 'V')):
            r = rd.cross_validate(1, prof, variant, [0.0, 1.0] if prof == 'LAN' else [60.0, 100.0], 3, 7)
            self.assertEqual(r['identical'], r['schedules'], (prof, variant))


if __name__ == '__main__':
    unittest.main()
