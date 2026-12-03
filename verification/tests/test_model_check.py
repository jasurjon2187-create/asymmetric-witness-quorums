import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import model_check as mc  # noqa: E402
from model_check import check  # noqa: E402


class ModelCheckTest(unittest.TestCase):
    def test_exclusion_holds_within_fault_bound(self):
        for b in (0, 1):
            _, _, _, r = check(1, b, 'A', ('C',), 1)
            self.assertEqual(r['excl_violations'], 0)
            self.assertEqual(r['p_fence_mismatches'], 0)
            self.assertEqual(r['p_stall_mismatches'], 0)
            self.assertEqual(r['p_exec_mismatches'], 0)

    def test_exclusion_fails_at_f_plus_one(self):
        _, _, _, r = check(1, 2, 'A', ('C',), 1)
        self.assertGreater(r['excl_violations'], 0)
        self.assertEqual(r['excl_counterexample'], ['PREPARE0C', 'FENCE', 'FINAL0C'])

    def test_rollback_counts_against_budget(self):
        self.assertEqual(check(1, 0, 'A', ('C',), 0, 1)[3]['excl_violations'], 0)
        self.assertGreater(check(1, 1, 'A', ('C',), 0, 1)[3]['excl_violations'], 0)
        self.assertGreater(check(1, 0, 'A', ('C',), 0, 2)[3]['excl_violations'], 0)

    def test_signature_released_before_rollback_stays_usable(self):
        # Reviewer counterexample: PREPARE x4, FINAL by w1, rollback w1, FINAL by w2 and w3.
        # The certificate exists although only two durable FINAL votes remain.
        m, states, _, _ = check(1, 0, 'A', ('C',), 0, 1)
        hit = [s for s in states if m.exec_cert(s) and m.honest_final_c(s) == 2
               and any(w[2] == 1 and ('F', 0, 'C') in w[1] and w[0][1] == mc.NONE for w in s[0])]
        self.assertTrue(hit)

    def test_rollback_budget_counts_distinct_witnesses(self):
        m, states, _, _ = check(1, 0, 'A', ('C',), 0, 1)
        self.assertTrue(all(sum(w[2] for w in s[0]) <= 1 for s in states))
        # The same witness may be rolled back twice: FINAL, rollback, FENCE, rollback.
        twice = [s for s in states if any(w[2] == 1 and ('F', 0, 'C') in w[1] and ('X',) in w[1]
                                          and w[0] == mc.INIT for w in s[0])]
        self.assertTrue(twice)

    def test_rollback_before_and_after_quorum(self):
        m, states, _, _ = check(1, 0, 'A', ('C',), 0, 1)
        before = [s for s in states if not m.exec_cert(s) and any(w[2] for w in s[0])]
        after = [s for s in states if m.exec_cert(s) and any(w[2] and w[0] == mc.INIT for w in s[0])]
        self.assertTrue(before and after)

    def test_view_reports_survive_rollback(self):
        m, states, _, _ = check(1, 0, 'A', ('C',), 1, 1)
        two_reports = [s for s in states if any(len({st[1] for st in w[1] if st[0] == 'V1'}) >= 2 for w in s[0])]
        self.assertTrue(two_reports)

    def test_stall_reachable_iff_b_le_f_minus_1(self):
        self.assertGreater(check(1, 0, 'A', ('C',), 1)[3]['stall_states'], 0)
        self.assertEqual(check(1, 1, 'A', ('C',), 1)[3]['stall_states'], 0)

    def test_v_decision_reachable_from_view0(self):
        for b in (0, 1):
            _, _, _, r = check(1, b, 'V', ('C', 'R'), 1)
            self.assertEqual(r['agree_violations'], 0)
            self.assertEqual(r['view0_stall_states'], 0)
            self.assertEqual(r['v_live_silent_byzantine_failures'], 0)


class ConformanceTest(unittest.TestCase):
    def test_transition_agreement_and_mutant_detection(self):
        import impl_check as ic
        r = ic.run(1, 1)
        self.assertEqual(r['transition_mismatches'], 0)
        self.assertEqual(r['certificate_mismatches'], 0)
        orig = mc.Model.local_moves

        def mutated(self, s, H, ghosts):
            yield from orig(self, s, H, ghosts)
            p0, f0, r1, p1, f1, fence = s
            if not fence and f0 == 'C':           # seeded bug: FENCE after FINAL
                yield 'FENCE', (p0, f0, r1, p1, f1, 1)
        mc.Model.local_moves = mutated
        try:
            self.assertGreater(ic.run(1, 0)['transition_mismatches'], 0)
        finally:
            mc.Model.local_moves = orig


class RollbackConformanceTest(unittest.TestCase):
    def test_rollback_transition_agreement(self):
        import impl_check_rollback as icr
        r = icr.run(1, 0, 1)
        self.assertEqual(r['transition_mismatches'], 0)
        self.assertEqual(r['certificate_mismatches'], 0)
        self.assertEqual(r['image_divergences'], 0)
        self.assertEqual(r['abstract_minus_impl'] + r['impl_minus_abstract'], 0)
        self.assertGreater(r['rollback_transitions'], 0)
        # The reviewer's schedule is reachable with real signatures: an execution
        # certificate exists while fewer than q durable FINAL votes remain.
        self.assertGreater(r['exec_cert_with_fewer_than_q_durable_finals'], 0)
        r = icr.run(1, 1, 1)                     # b + r = f + 1
        self.assertGreater(r['exclusion_violations'], 0)
        self.assertTrue(r['violations_all_named_faulty'])
        self.assertTrue(r['violations_all_evidence_verified'])
        self.assertGreaterEqual(r['min_named'], 2)

    def test_history_erasing_model_is_detected(self):
        # The revision-2 abstraction, in which a rollback also erased the
        # witness's released signatures, disagrees with the real code.
        import impl_check_rollback as icr

        class ErasingModel(mc.Model):
            @staticmethod
            def rolled_back(w):
                return (mc.INIT, (), 1)
        r = icr.run(1, 0, 1, model_cls=ErasingModel)
        self.assertGreater(r['certificate_mismatches'] + r['transition_mismatches']
                           + r['impl_minus_abstract'], 0)


if __name__ == '__main__':
    unittest.main()
