"""Characterisation tests for the scope of V's termination claim.

V's prototype accepts NEWVIEW for any higher view without a timeout
certificate or leader authorisation. A collector that advances the view after
every PREPARE quorum, before FINAL is delivered, therefore postpones the
decision indefinitely. The manuscript consequently claims only bounded decision
reachability for V under its recovery driver, not termination.
"""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import new_txn, signed_event  # noqa: E402
from xxxi_core import RecoveryGroup  # noqa: E402


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


class VLivenessLimits(unittest.TestCase):
    def test_newview_storm_postpones_final_indefinitely(self):
        user, bank = key('vl-user'), key('vl-bank')
        g = RecoveryGroup(1, user.public_key(), bank.public_key(), keys=[key(f'vl-w{i}') for i in range(4)])
        try:
            tx = new_txn('VL-1', 'synthetic-account', 'synthetic-payee', 100)
            ev = signed_event('COMMIT', tx, user, bank_key=bank)
            vc = None
            for view in range(0, 5):
                pqc, _ = g.prepare_round(ev, 'VL-1', view, vc)
                self.assertIsNotNone(pqc, f'PREPARE quorum in view {view}')
                for node in g.nodes:                    # unauthorised view advance
                    self.assertIsNotNone(node.new_view('VL-1', view + 1))
                fin, _ = g.final_round(ev, 'VL-1', pqc)
                self.assertIsNone(fin, f'FINAL refused after advance from view {view}')
                vc, _ = g.start_view('VL-1', view + 1)
                self.assertIsNotNone(vc)
        finally:
            g.close()

    def test_conflicting_lock_is_not_replaced_by_a_new_view(self):
        """A witness locked on X (by its FINAL vote) refuses to PREPARE Y in a later view
        whose VIEW certificate does not carry a lock for Y; its FINAL rule also refuses
        any value other than its lock (xxxi_core.RecoveryWitness.final)."""
        user, bank = key('vl2-user'), key('vl2-bank')
        g = RecoveryGroup(1, user.public_key(), bank.public_key(), keys=[key(f'vl2-w{i}') for i in range(4)])
        try:
            tx = new_txn('VL-2', 'synthetic-account', 'synthetic-payee', 100)
            c = signed_event('COMMIT', tx, user, bank_key=bank)
            r = signed_event('REVOKE', tx, user)
            pqc, _ = g.prepare_round(c, 'VL-2', 0)
            self.assertIsNotNone(g.nodes[0].final(c, 'VL-2', pqc))   # w0 locks C in view 0
            # Collector builds view 1 from reports that omit w0's lock.
            vc, _ = g.start_view('VL-2', 1, order=[1, 2, 3, 0])
            self.assertIsNone(g.safe_value(vc, 'VL-2', 1))
            self.assertIsNone(g.nodes[0].prepare(r, 'VL-2', 1, vc))   # lock C blocks R
        finally:
            g.close()


    def test_stale_messages_from_older_views_are_refused(self):
        """Delayed view-0 requests that arrive after a witness moved to view 1 are refused."""
        user, bank = key('vl3-user'), key('vl3-bank')
        g = RecoveryGroup(1, user.public_key(), bank.public_key(), keys=[key(f'vl3-w{i}') for i in range(4)])
        try:
            tx = new_txn('VL-3', 'synthetic-account', 'synthetic-payee', 100)
            c = signed_event('COMMIT', tx, user, bank_key=bank)
            r = signed_event('REVOKE', tx, user)
            pqc0, _ = g.prepare_round(c, 'VL-3', 0, order=[0, 1, 2])
            self.assertIsNotNone(pqc0)
            vc, _ = g.start_view('VL-3', 1, stop_at_q=False)      # every witness now in view 1
            self.assertIsNotNone(vc)
            self.assertIsNone(g.nodes[3].prepare(c, 'VL-3', 0))   # late view-0 PREPARE
            self.assertIsNone(g.nodes[3].prepare(r, 'VL-3', 0))
            for i in range(4):                                    # late view-0 FINAL
                self.assertIsNone(g.nodes[i].final(c, 'VL-3', pqc0))
        finally:
            g.close()

    def test_decision_once_view_changes_stop_with_silent_witness(self):
        """Two collectors alternately advance views; once interference stops, a single
        recovery driver decides with b = f silent witnesses. This illustrates the
        bounded reachability claim, not a termination guarantee."""
        user, bank = key('vl4-user'), key('vl4-bank')
        g = RecoveryGroup(1, user.public_key(), bank.public_key(), keys=[key(f'vl4-w{i}') for i in range(4)])
        try:
            tx = new_txn('VL-4', 'synthetic-account', 'synthetic-payee', 100)
            c = signed_event('COMMIT', tx, user, bank_key=bank)
            r = signed_event('REVOKE', tx, user)
            silent = (3,)
            vc = None
            for view, ev in ((0, c), (1, r), (2, c)):             # collectors take turns
                safe = g.safe_value(vc, 'VL-4', view) if vc else None
                pqc, _ = g.prepare_round(safe or ev, 'VL-4', view, vc, offline=silent)
                self.assertIsNotNone(pqc)
                vc, _ = g.start_view('VL-4', view + 1, offline=silent)   # the other collector interrupts
                self.assertIsNotNone(vc)
            safe = g.safe_value(vc, 'VL-4', 3)
            pqc, _ = g.prepare_round(safe or r, 'VL-4', 3, vc, offline=silent)
            self.assertIsNotNone(pqc)
            fin, _ = g.final_round(pqc['event'], 'VL-4', pqc, offline=silent)
            self.assertIsNotNone(fin)
            self.assertTrue(g.check_recovery_bundle(fin, vc, 'VL-4'))
        finally:
            g.close()


if __name__ == '__main__':
    unittest.main()
