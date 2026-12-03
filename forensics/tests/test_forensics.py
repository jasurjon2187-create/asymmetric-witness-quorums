import copy
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))
sys.path.insert(0, str(ROOT / 'ledger' / 'src'))
sys.path.insert(0, str(ROOT / 'forensics' / 'src'))

from forensics import (extract_culprits, verify_culprit_record, extract_equivocation_pairs,  # noqa: E402
                       verify_equivocation_pair, culprits_same_view_finals, AccountableAuditor)
from forensics_experiment import Fixture, mutations  # noqa: E402
from xxxiii_ledger import from_group  # noqa: E402
from xxx_core import signed_event, new_txn  # noqa: E402


class ForensicsTest(unittest.TestCase):
    def test_minimum_intersection_identified_strict(self):
        for f in (1, 2):
            fx = Fixture(f, f'unit-{f}')
            try:
                fc, rc = fx.attack(set(range(f + 1)), tuple(range(f + 1)), random.Random(f))
                ver = from_group(fx.g)
                res = extract_culprits(fc, rc, ver, fx.tx)
                self.assertEqual(res['status'], 'CONFLICT')
                self.assertEqual(sorted(r['witness'] for r in res['records']), list(range(f + 1)))
                for r in res['records']:
                    self.assertTrue(verify_culprit_record(r, ver, fx.tx))
            finally:
                fx.close()

    def test_strict_mode_rejects_unregistered_body_and_wrong_principal(self):
        fx = Fixture(1, 'unit-strict')
        try:
            fc, rc = fx.attack({0, 1}, (0, 1), random.Random(2))
            ver = from_group(fx.g)
            other = new_txn(fx.txid, 'other-account', 'synthetic-payee', 5000)
            self.assertEqual(extract_culprits(fc, rc, ver, other)['status'], 'NO_VALID_CONFLICT')
            rec = extract_culprits(fc, rc, ver, fx.tx)['records'][0]
            self.assertFalse(verify_culprit_record(rec, ver, other))
            # A record whose withdrawal event is signed by a different "payer" key is
            # still a valid witness pair but not valid strict evidence.
            forged = copy.deepcopy(rec)
            from forensics_experiment import key
            mallory = key('mallory')
            forged['fence']['event'] = signed_event('REVOKE', fx.tx, mallory)
            self.assertFalse(verify_culprit_record(forged, ver, fx.tx))
        finally:
            fx.close()

    def test_no_record_without_conflict(self):
        fx = Fixture(1, 'unit-noconf')
        try:
            fc, rc = fx.attack({0, 1}, (0, 1), random.Random(3))
            ver = from_group(fx.g)
            self.assertEqual(extract_culprits(fc, fc, ver, fx.tx)['status'], 'NO_VALID_CONFLICT')
            self.assertEqual(extract_culprits(rc, rc, ver, fx.tx)['status'], 'NO_VALID_CONFLICT')
            self.assertEqual(extract_equivocation_pairs(fc, rc, 'other', fx.g.policy_id, fx.g.pubs), [])
            self.assertEqual(extract_equivocation_pairs(fc, rc, fx.txid, 'other-policy', fx.g.pubs), [])
        finally:
            fx.close()

    def test_pair_level_is_weaker_than_strict(self):
        fx = Fixture(1, 'unit-pair')
        try:
            fc, rc = fx.attack({0, 1}, (0, 1), random.Random(5))
            pairs = extract_equivocation_pairs(fc, rc, fx.txid, fx.g.policy_id, fx.g.pubs)
            self.assertEqual(len(pairs), 2)
            for r in pairs:
                self.assertTrue(verify_equivocation_pair(r, fx.g.policy_id, fx.g.pubs))
        finally:
            fx.close()

    def test_mutations_rejected(self):
        fx = Fixture(1, 'unit-mut')
        try:
            fc, rc = fx.attack({0, 1}, (0, 1), random.Random(4))
            ver = from_group(fx.g)
            rec = extract_culprits(fc, rc, ver, fx.tx)['records'][0]
            for name, m in mutations(rec):
                self.assertFalse(verify_culprit_record(m, ver, fx.tx), name)
        finally:
            fx.close()

    def test_honest_witness_never_signs_both(self):
        fx = Fixture(1, 'unit-honest')
        try:
            pq_votes = [{'id': i, 'signature': fx.g.nodes[i].prepare(fx.ce, fx.txid, 0)} for i in range(4)]
            pqc = fx.g.prepare_qc(fx.ce, 0, pq_votes[:3])
            for i in range(4):
                self.assertIsNotNone(fx.g.nodes[i].final(fx.ce, fx.txid, pqc))
                self.assertIsNone(fx.g.nodes[i].fence(fx.re, fx.txid))
        finally:
            fx.close()

    def test_auditor_requires_registration(self):
        fx = Fixture(1, 'unit-aud')
        try:
            fc, rc = fx.attack({0, 1}, (0, 1), random.Random(6))
            ver = from_group(fx.g)
            unregistered = AccountableAuditor(ver, lambda t: None)
            self.assertEqual(unregistered.submit(fc, 'COMMIT')['status'], 'INVALID')
            aud = AccountableAuditor(ver, lambda t: fx.tx if t == fx.txid else None)
            self.assertEqual(aud.submit(fc, 'COMMIT')['status'], 'RECORDED')
            out = aud.submit(rc, 'REVOKE')
            self.assertEqual(out['status'], 'EQUIVOCATION')
            self.assertEqual(out['culprits'], [0, 1])
        finally:
            fx.close()

    def test_same_view_finals(self):
        fx = Fixture(1, 'unit-sameview')
        try:
            fin_c = [fx.sig(i, 'FINAL', fx.ce) for i in range(3)]
            fin_r = [fx.sig(i, 'FINAL', fx.re) for i in range(1, 4)]
            a = dict(version='XXXI.1', policy_id=fx.g.policy_id, view=0, event=fx.ce, votes=fin_c)
            b = dict(version='XXXI.1', policy_id=fx.g.policy_id, view=0, event=fx.re, votes=fin_r)
            out = culprits_same_view_finals(a, b, fx.txid, fx.g.policy_id, fx.g.pubs)
            self.assertEqual([w for w, _, _ in out], [1, 2])
        finally:
            fx.close()



class HigherViewEvidenceTest(unittest.TestCase):
    """Strict evidence for execution certificates formed after view changes."""

    def build(self, view, label):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from xxx_core import b64
        from xxxi_core import VERSION, msg, status_signable
        from xxxii_core import FenceGroup, FENCE_VERSION, fence_signable

        def key(lbl):
            return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(lbl.encode()).digest())
        user, bank = key(f'{label}-user'), key(f'{label}-bank')
        keys = [key(f'{label}-w{i}') for i in range(4)]
        g = FenceGroup(1, user.public_key(), bank.public_key(), keys=keys)
        tx = new_txn(f'HV-{label}', 'synthetic-account', 'synthetic-payee', 900)
        g.register_transaction(tx)
        txid = tx['txn_id']
        ce = signed_event('COMMIT', tx, user, bank_key=bank)
        re = signed_event('REVOKE', tx, user)
        vc = None
        for v in range(1, view + 1):                         # real view changes
            reports = [g.nodes[i].new_view(txid, v) for i in range(3)]
            vc = dict(version=VERSION, policy_id=g.policy_id, target_view=v, reports=reports)
        votes = [{'id': i, 'signature': g.nodes[i].prepare(ce, txid, view, vc)} for i in range(3)]
        pqc = g.prepare_qc(ce, view, votes)
        fin = [{'id': i, 'signature': g.nodes[i].final(ce, txid, pqc)} for i in range(3)]
        fc = g.final_qc(ce, view, pqc, fin)
        assert g.check_final(fc, txid) and all(v['signature'] for v in fin)
        # Witnesses 0 and 1 are Byzantine (f + 1 = 2): they also sign FENCE; witness 3 is honest.
        fv = [{'id': i, 'signature': b64(keys[i].sign(fence_signable(g.policy_id, txid, re)))} for i in (0, 1)]
        fv.append({'id': 3, 'signature': g.nodes[3].fence(re, txid)})
        rc = dict(version=FENCE_VERSION, policy_id=g.policy_id, event=re, votes=fv)
        assert g.check_fence(rc, txid)
        aux = dict(keys=keys, user=user, re=re, ce=ce, VERSION=VERSION, msg=msg,
                   status_signable=status_signable, b64=b64)
        return g, tx, fc, rc, vc, aux

    def test_views_0_1_2_valid_conflicts_name_the_byzantine_witnesses(self):
        for view in (0, 1, 2):
            g, tx, fc, rc, vc, _ = self.build(view, f'hv{view}')
            try:
                ver = from_group(g)
                self.assertEqual(ver.verify_execution(fc, tx, vc), 'VALID')
                res = extract_culprits(fc, rc, ver, tx, vc)
                self.assertEqual(res['status'], 'CONFLICT', view)
                self.assertEqual(sorted(r['witness'] for r in res['records']), [0, 1])
                for r in res['records']:
                    self.assertTrue(verify_culprit_record(r, ver, tx))
                aud = AccountableAuditor(ver, lambda t, tx=tx: tx if t == tx['txn_id'] else None)
                self.assertEqual(aud.submit(fc, 'COMMIT', view_cert=vc)['status'], 'RECORDED')
                out = aud.submit(rc, 'REVOKE')
                self.assertEqual(out['status'], 'EQUIVOCATION')
                self.assertEqual(sorted(out['culprits']), [0, 1])
            finally:
                g.close()

    def test_missing_view_evidence_is_not_reported_as_no_conflict(self):
        for view in (1, 2):
            g, tx, fc, rc, vc, _ = self.build(view, f'hm{view}')
            try:
                ver = from_group(g)
                self.assertEqual(ver.verify_execution(fc, tx), 'MISSING_VIEW_EVIDENCE')
                self.assertEqual(extract_culprits(fc, rc, ver, tx)['status'], 'INCOMPLETE_EVIDENCE')
                aud = AccountableAuditor(ver, lambda t, tx=tx: tx if t == tx['txn_id'] else None)
                self.assertEqual(aud.submit(fc, 'COMMIT')['status'], 'INCOMPLETE_EVIDENCE')
            finally:
                g.close()

    def test_corrupted_view_evidence_is_rejected(self):
        g, tx, fc, rc, vc, aux = self.build(2, 'hc')
        try:
            ver = from_group(g)
            txid = tx['txn_id']
            bad = copy.deepcopy(vc)                                # tampered report signature
            bad['reports'][0]['signature'] = bad['reports'][1]['signature']
            self.assertEqual(ver.verify_execution(fc, tx, bad), 'INVALID')
            self.assertEqual(extract_culprits(fc, rc, ver, tx, bad)['status'], 'NO_VALID_CONFLICT')
            wrong = copy.deepcopy(vc)                              # VIEW certificate of another view
            wrong['target_view'] = 1
            self.assertEqual(ver.verify_execution(fc, tx, wrong), 'INVALID')
            short = copy.deepcopy(vc)                              # fewer than q reports
            short['reports'] = short['reports'][:2]
            self.assertEqual(ver.verify_execution(fc, tx, short), 'INVALID')
            dup = copy.deepcopy(vc)                                # duplicate reporter
            dup['reports'][2] = dup['reports'][0]
            self.assertEqual(ver.verify_execution(fc, tx, dup), 'INVALID')
            # A VIEW certificate whose strongest lock forces the withdrawal value:
            # a view-1 PREPARE certificate on the withdrawal, signed by keys
            # (witnesses of variant A refuse to sign it).
            k, VERSION, msg, ss, b64 = aux['keys'], aux['VERSION'], aux['msg'], aux['status_signable'], aux['b64']
            from xxx_core import canon, shahex
            d = shahex(canon(aux['re']))
            lock = dict(version=VERSION, policy_id=g.policy_id, view=1, event=aux['re'],
                        votes=[{'id': i, 'signature': b64(k[i].sign(msg('PREPARE', g.policy_id, txid, 1, d)))}
                               for i in range(3)])
            reports = [dict(id=i, target_view=2, lock=lock,
                            signature=b64(k[i].sign(ss(g.policy_id, txid, 2, lock)))) for i in range(3)]
            forced = dict(version=VERSION, policy_id=g.policy_id, target_view=2, reports=reports)
            self.assertTrue(ver.verify_view_cert(forced, tx, 2))
            self.assertEqual(ver.verify_execution(fc, tx, forced), 'INVALID')
            moved = copy.deepcopy(fc)                              # FINAL votes from another view
            moved['view'] = 1
            moved['prepare_qc']['view'] = 1
            self.assertEqual(ver.verify_execution(moved, tx, vc), 'INVALID')
            self.assertEqual(ver.verify_execution(fc, tx, None), 'MISSING_VIEW_EVIDENCE')
            self.assertFalse(ver.verify(fc, 'COMMIT', tx))         # the ledger applies view 0 only
        finally:
            g.close()


if __name__ == '__main__':
    unittest.main()
