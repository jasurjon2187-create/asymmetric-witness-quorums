import copy
import itertools
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import new_txn, signed_event, WitnessGroup, QuorumPolicy
from xxxi_core import RecoveryGroup, canon, b64, msg, shahex, status_signable

class StudyTests(unittest.TestCase):
    def setUp(self):
        self.u=Ed25519PrivateKey.generate();self.b=Ed25519PrivateKey.generate()
        self.tx=new_txn('tx-test','account-001','payee-002',12345)
        self.c=signed_event('COMMIT',self.tx,self.u,bank_key=self.b)
        self.r=signed_event('REVOKE',self.tx,self.u)

    def group(self,f=1,**kw):return RecoveryGroup(f,self.u.public_key(),self.b.public_key(),**kw)

    def split(self,g,commit_count):
        n=g.policy.n
        for i in range(n):
            e=self.c if i<commit_count else self.r
            self.assertIsNotNone(g.nodes[i].prepare(e,'tx-test',0))

    def recover(self,g,view=1,offline=(),event=None):
        vc,_=g.start_view('tx-test',view,offline=offline)
        self.assertIsNotNone(vc)
        self.assertTrue(g.check_view_cert(vc,'tx-test',view))
        chosen=event or (g.safe_value(vc,'tx-test',view) or self.r)
        pqc,_=g.prepare_round(chosen,'tx-test',view,vc,offline=offline)
        self.assertIsNotNone(pqc)
        self.assertTrue(g.check_prepare_qc(pqc,'tx-test'))
        fqc,_=g.final_round(chosen,'tx-test',pqc,offline=offline)
        self.assertIsNotNone(fqc)
        self.assertTrue(g.check_final(fqc,'tx-test'))
        self.assertTrue(g.check_recovery_bundle(fqc,vc,'tx-test'))
        return vc,pqc,fqc

    def test_split_4_recovered(self):
        g=self.group();self.split(g,2)
        vc,pqc,fqc=self.recover(g)
        self.assertEqual(fqc['event']['kind'],'REVOKE');g.close()

    def test_split_7_recovered(self):
        g=self.group(2);self.split(g,3)
        self.assertEqual(self.recover(g)[2]['event']['kind'],'REVOKE');g.close()

    def test_all_split_masks_4(self):
        for ones in itertools.combinations(range(4),2):
            g=self.group()
            for i in range(4):g.nodes[i].prepare(self.c if i in ones else self.r,'tx-test',0)
            self.recover(g);g.close()

    def test_all_split_masks_7(self):
        for ones in itertools.combinations(range(7),3):
            g=self.group(2)
            for i in range(7):g.nodes[i].prepare(self.c if i in ones else self.r,'tx-test',0)
            self.recover(g);g.close()

    def test_one_offline_recovers_4(self):
        g=self.group();self.split(g,2)
        self.recover(g,offline=(0,));g.close()

    def test_two_offline_recovers_7(self):
        g=self.group(2);self.split(g,3)
        self.recover(g,offline=(0,4));g.close()

    def test_excess_offline_no_quorum(self):
        g=self.group();self.split(g,2)
        vc,_=g.start_view('tx-test',1,offline=(0,1))
        self.assertIsNone(vc);g.close()

    def test_no_revoke_priority_without_explicit_policy(self):
        # Important negative control: with no older FINAL lock, a valid COMMIT
        # may also win view 1. View-change is not a revocation-priority protocol.
        g=self.group();self.split(g,2)
        vc,_=g.start_view('tx-test',1)
        pqc,_=g.prepare_round(self.c,'tx-test',1,vc)
        self.assertIsNotNone(pqc)
        fqc,_=g.final_round(self.c,'tx-test',pqc)
        self.assertTrue(g.check_final(fqc,'tx-test'))
        self.assertEqual(fqc['event']['kind'],'COMMIT')
        g.close()

    def test_prepared_but_no_final_can_switch(self):
        g=self.group();pqc,_=g.prepare_round(self.c,'tx-test')
        self.assertTrue(g.check_prepare_qc(pqc,'tx-test'))
        vc,_,fc=self.recover(g)
        self.assertEqual(fc['event']['kind'],'REVOKE');g.close()

    def test_prior_final_commit_forces_commit_every_subset_4(self):
        for chosen in itertools.combinations(range(4),3):
            g=self.group();pqc,_=g.prepare_round(self.c,'tx-test')
            fc,_=g.final_round(self.c,'tx-test',pqc)
            self.assertTrue(g.check_final(fc,'tx-test'))
            vc,_=g.start_view('tx-test',1,order=list(chosen)+[i for i in range(4) if i not in chosen])
            self.assertEqual(g.safe_value(vc,'tx-test',1),self.c)
            self.assertIsNone(g.nodes[chosen[0]].prepare(self.r,'tx-test',1,vc))
            g.close()

    def test_prior_final_commit_forces_commit_subsets_7(self):
        for chosen in itertools.combinations(range(7),5):
            g=self.group(2);pqc,_=g.prepare_round(self.c,'tx-test')
            fc,_=g.final_round(self.c,'tx-test',pqc)
            self.assertTrue(g.check_final(fc,'tx-test'))
            vc,_=g.start_view('tx-test',1,order=list(chosen)+[i for i in range(7) if i not in chosen])
            self.assertEqual(g.safe_value(vc,'tx-test',1),self.c)
            g.close()

    def test_repeat_view_and_votes_identical(self):
        g=self.group();vc,_=g.start_view('tx-test',1)
        a=g.nodes[0].new_view('tx-test',1)
        b=g.nodes[0].new_view('tx-test',1)
        self.assertEqual(a,b)
        pqc,_=g.prepare_round(self.c,'tx-test',1,vc)
        s1=g.nodes[0].prepare(self.c,'tx-test',1,vc)
        s2=g.nodes[0].prepare(self.c,'tx-test',1,vc)
        self.assertEqual(s1,s2)
        self.assertTrue(g.check_prepare_qc(pqc,'tx-test'));g.close()

    def test_wrong_value_same_round_refused(self):
        g=self.group();g.nodes[0].prepare(self.c,'tx-test',0)
        self.assertIsNone(g.nodes[0].prepare(self.r,'tx-test',0));g.close()

    def test_invalid_user_commit_refused(self):
        g=self.group();other=Ed25519PrivateKey.generate()
        forged=signed_event('COMMIT',self.tx,other,bank_key=self.b)
        self.assertIsNone(g.nodes[0].prepare(forged,'tx-test',0));g.close()

    def test_missing_bank_signature_refused(self):
        g=self.group();bad=copy.deepcopy(self.c);bad['bank_signature']=None
        self.assertIsNone(g.nodes[0].prepare(bad,'tx-test',0));g.close()

    def test_tamper_recipient_refused(self):
        g=self.group();bad=copy.deepcopy(self.r);bad['tx']['payee']='attacker'
        self.assertIsNone(g.nodes[0].prepare(bad,'tx-test',0));g.close()

    def test_wrong_txid_refused(self):
        g=self.group()
        self.assertIsNone(g.nodes[0].prepare(self.r,'wrong',0));g.close()

    def test_old_round_vote_rejected_after_new_view(self):
        g=self.group();vc,_=g.start_view('tx-test',1)
        self.assertIsNone(g.nodes[0].prepare(self.r,'tx-test',0));g.close()

    def test_fake_view_sig_refused(self):
        g=self.group();vc,_=g.start_view('tx-test',1)
        bad=copy.deepcopy(vc);bad['reports'][0]['signature']=bad['reports'][1]['signature']
        self.assertFalse(g.check_view_cert(bad,'tx-test',1));g.close()

    def test_fake_view_lock_refused(self):
        g=self.group();pqc,_=g.prepare_round(self.c,'tx-test');g.final_round(self.c,'tx-test',pqc)
        vc,_=g.start_view('tx-test',1)
        bad=copy.deepcopy(vc);bad['reports'][0]['lock']=None
        self.assertFalse(g.check_view_cert(bad,'tx-test',1));g.close()

    def test_view_membership_deduplicates(self):
        g=self.group();vc,_=g.start_view('tx-test',1)
        bad=copy.deepcopy(vc);bad['reports'][2]=copy.deepcopy(bad['reports'][0])
        self.assertFalse(g.check_view_cert(bad,'tx-test',1));g.close()

    def test_missing_recovery_evidence_rejected(self):
        g=self.group();self.split(g,2)
        vc,_,final=self.recover(g)
        self.assertFalse(g.check_recovery_bundle(final,None,'tx-test'))
        bad=copy.deepcopy(vc);bad['reports'][0]['lock']={'fake':'qc'}
        self.assertFalse(g.check_recovery_bundle(final,bad,'tx-test'))
        g.close()

        g=self.group();vc,_=g.start_view('tx-test',1)
        self.assertFalse(g.check_view_cert(vc,'tx-test',2));g.close()

    def test_cert_tamper_false(self):
        g=self.group();pqc,_=g.prepare_round(self.c,'tx-test')
        fqc,_=g.final_round(self.c,'tx-test',pqc)
        bad=copy.deepcopy(fqc);bad['votes'][0]['signature']=bad['votes'][1]['signature']
        self.assertFalse(g.check_final(bad,'tx-test'));g.close()

    def test_final_requires_prepared_own_vote(self):
        g=self.group();pqc,_=g.prepare_round(self.c,'tx-test')
        self.assertIsNone(g.nodes[3].final(self.c,'tx-test',pqc));g.close()

    def test_precommit_requires_valid_qc(self):
        g=self.group();pqc,_=g.prepare_round(self.c,'tx-test')
        pqc['votes'].pop()
        self.assertIsNone(g.nodes[0].final(self.c,'tx-test',pqc));g.close()

    def test_commit_does_not_auto_override_revoke(self):
        g=self.group();pqc,_=g.prepare_round(self.r,'tx-test')
        fc,_=g.final_round(self.r,'tx-test',pqc)
        self.assertTrue(g.check_final(fc,'tx-test'))
        vc,_=g.start_view('tx-test',1)
        self.assertEqual(g.safe_value(vc,'tx-test',1),self.r)
        g.close()

    def test_reopen_persistent_lock(self):
        with tempfile.TemporaryDirectory() as d:
            keys=[Ed25519PrivateKey.generate() for _ in range(4)]
            g=self.group(keys=keys,db_dir=d)
            pqc,_=g.prepare_round(self.c,'tx-test')
            fc,_=g.final_round(self.c,'tx-test',pqc)
            self.assertTrue(g.check_final(fc,'tx-test'));g.close()
            g2=self.group(keys=keys,db_dir=d)
            vc,_=g2.start_view('tx-test',1)
            self.assertEqual(g2.safe_value(vc,'tx-test',1),self.c)
            g2.close()

    def test_new_view_idempotent_without_rewind(self):
        g=self.group();g.nodes[0].new_view('tx-test',3)
        self.assertIsNone(g.nodes[0].new_view('tx-test',2));g.close()

    def test_final_view_cert_cannot_mix_policy(self):
        g=self.group();g2=self.group()
        pqc,_=g.prepare_round(self.c,'tx-test')
        self.assertFalse(g2.check_prepare_qc(pqc,'tx-test'))
        g.close();g2.close()

    def test_terminal_vote_reset_is_unsafe_negative_control(self):
        # Intentionally damaged laboratory state, not a feature of the proposed protocol.
        wg=WitnessGroup(QuorumPolicy(1),self.b.public_key(),self.u.public_key())
        a=wg.solicit(self.c,self.u.public_key())['certificate']
        self.assertTrue(wg.verify(a,self.u.public_key()))
        for w in wg.nodes[:3]:w.conn.execute('DELETE FROM votes')
        z=wg.solicit(self.r,self.u.public_key())['certificate']
        self.assertTrue(wg.verify(z,self.u.public_key()))
        self.assertNotEqual(a['event']['kind'],z['event']['kind']);wg.close()

if __name__=='__main__':unittest.main()
