import unittest, tempfile, os, copy, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import new_txn,signed_event
from xxxii_core import FenceGroup
from xxxi_core import RecoveryGroup

class FenceTests(unittest.TestCase):
    def setUp(self):
        self.uk=Ed25519PrivateKey.generate();self.bk=Ed25519PrivateKey.generate()
        self.keys=[Ed25519PrivateKey.generate() for _ in range(7)]
        self.g=FenceGroup(1,self.uk.public_key(),self.bk.public_key(),keys=self.keys[:4])
        self.tx=new_txn('T1','acct','payee',123456)
        self.c=signed_event('COMMIT',self.tx,self.uk,bank_key=self.bk)
        self.r=signed_event('REVOKE',self.tx,self.uk)
        self.g.register_transaction(self.tx)
    def tearDown(self):self.g.close()
    def test_01_success(self):
        rc,k=self.g.fence_round(self.r,'T1');self.assertTrue(self.g.check_fence(rc,'T1'))
        self.assertEqual(k,3)
    def test_02_revoke_prepared_commit(self):
        pq,_=self.g.prepare_round(self.c,'T1');self.assertIsNotNone(pq)
        rc,_=self.g.fence_round(self.r,'T1');self.assertTrue(self.g.check_fence(rc,'T1'))
        fc,_=self.g.final_round(self.c,'T1',pq);self.assertIsNone(fc)
    def test_03_fence_before_prepare(self):
        self.g.fence_round(self.r,'T1');pq,_=self.g.prepare_round(self.c,'T1');self.assertIsNone(pq)
    def test_04_prior_final_blocks_fence(self):
        pq,_=self.g.prepare_round(self.c,'T1');fc,_=self.g.final_round(self.c,'T1',pq)
        self.assertTrue(self.g.check_final(fc,'T1'))
        rc,_=self.g.fence_round(self.r,'T1');self.assertIsNone(rc)
    def test_05_partial_final_allows_fence_only_if_quorum(self):
        pq,_=self.g.prepare_round(self.c,'T1');s=self.g.nodes[0].final(self.c,'T1',pq);self.assertIsNotNone(s)
        rc,_=self.g.fence_round(self.r,'T1');self.assertIsNotNone(rc)
        self.assertTrue(self.g.check_fence(rc,'T1'))
    def test_06_two_final_votes_block_fence(self):
        pq,_=self.g.prepare_round(self.c,'T1')
        for i in (0,1):self.g.nodes[i].final(self.c,'T1',pq)
        rc,_=self.g.fence_round(self.r,'T1');self.assertIsNone(rc)
    def test_07_idempotent_receipt(self):
        rc,_=self.g.fence_round(self.r,'T1');again,_=self.g.fence_round(self.r,'T1')
        self.assertEqual(rc,again)
    def test_08_no_quorum(self):
        rc,_=self.g.fence_round(self.r,'T1',offline={0,1});self.assertIsNone(rc)
    def test_09_f_offline(self):
        rc,_=self.g.fence_round(self.r,'T1',offline={0});self.assertIsNotNone(rc)
    def test_10_wrong_event(self):
        rc,_=self.g.fence_round(self.c,'T1');self.assertIsNone(rc)
    def test_11_wrong_txid(self):
        rc,_=self.g.fence_round(self.r,'T2');self.assertIsNone(rc)
    def test_12_wrong_user_signature(self):
        bad=copy.deepcopy(self.r); bad['tx']['amount_minor']+=1
        rc,_=self.g.fence_round(bad,'T1');self.assertIsNone(rc)
    def test_13_no_bank_signature_reject_commit(self):
        bad=copy.deepcopy(self.c);bad['bank_signature']=None
        pq,_=self.g.prepare_round(bad,'T1');self.assertIsNone(pq)
    def test_14_wrong_witness_signature(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['votes'][0]['signature']=rc['votes'][1]['signature']
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_15_duplicate_signer(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['votes'][1]['id']=rc['votes'][0]['id']
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_16_insufficient_votes(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['votes'].pop()
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_17_modified_receipt(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['event']['tx']['payee']='attacker'
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_18_epoch_signature_protected(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['event']['epoch']=2
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_19_cert_cross_policy(self):
        rc,_=self.g.fence_round(self.r,'T1')
        g2=FenceGroup(1,self.uk.public_key(),self.bk.public_key())
        try:self.assertFalse(g2.check_fence(rc,'T1'))
        finally:g2.close()
    def test_20_wrong_version(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['version']='XXXI.1'
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_21_invalid_id_type(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['votes'][0]['id']=True
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_22_fence_across_view(self):
        rc,_=self.g.fence_round(self.r,'T1');v,_=self.g.start_view('T1',1)
        self.assertIsNotNone(v)
        p,_=self.g.prepare_round(self.c,'T1',1,v)
        self.assertIsNone(p)
    def test_23_recovery_bundle_without_fence_fake(self):
        rc,_=self.g.fence_round(self.r,'T1')
        for view in (1,2,3):
            vc,_=self.g.start_view('T1',view)
            pc,_=self.g.prepare_round(self.c,'T1',view,vc)
            self.assertIsNone(pc)
    def test_24_distinct_revoke_event_rejected(self):
        rc,_=self.g.fence_round(self.r,'T1')
        r2=signed_event('REVOKE',self.tx,self.uk,epoch=2)
        self.assertIsNone(self.g.nodes[0].fence(r2,'T1'))
    def test_25_restart_retains_fence(self):
        with tempfile.TemporaryDirectory() as d:
            g=FenceGroup(1,self.uk.public_key(),self.bk.public_key(),keys=self.keys[:4],db_dir=d)
            g.register_transaction(self.tx)
            r,_=g.fence_round(self.r,'T1');g.close()
            g2=FenceGroup(1,self.uk.public_key(),self.bk.public_key(),keys=self.keys[:4],db_dir=d)
            try:
                g2.register_transaction(self.tx)
                self.assertIsNotNone(g2.fence_round(self.r,'T1')[0]);self.assertIsNone(g2.prepare_round(self.c,'T1')[0])
            finally:g2.close()
    def test_26_revoke_after_prepared_commit_no_view(self):
        pc,_=self.g.prepare_round(self.c,'T1');self.assertIsNotNone(pc)
        r,_=self.g.fence_round(self.r,'T1');self.assertIsNotNone(r)
    def test_27_one_bad_witness_cannot_force_two_certs(self):
        pc,_=self.g.prepare_round(self.c,'T1'); fc,_=self.g.final_round(self.c,'T1',pc)
        self.assertIsNotNone(fc)
        # one malicious private key can sign a fake fence, but not gather q=3
        rc,_=self.g.fence_round(self.r,'T1');self.assertIsNone(rc)
    def test_28_wrong_event_kind_certificate(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['event']['kind']='COMMIT'
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_29_two_txns_independent(self):
        self.g.fence_round(self.r,'T1')
        tx2=new_txn('T2','acct','another',222)
        c2=signed_event('COMMIT',tx2,self.uk,bank_key=self.bk)
        self.g.register_transaction(tx2)
        pq,_=self.g.prepare_round(c2,'T2');fc,_=self.g.final_round(c2,'T2',pq)
        self.assertTrue(self.g.check_final(fc,'T2'))
    def test_30_n7(self):
        g=FenceGroup(2,self.uk.public_key(),self.bk.public_key(),keys=self.keys)
        try:
            g.register_transaction(self.tx)
            rc,k=g.fence_round(self.r,'T1');self.assertEqual(k,5);self.assertTrue(g.check_fence(rc,'T1'))
            self.assertIsNone(g.prepare_round(self.c,'T1')[0])
        finally:g.close()
    def test_31_replay_aliased_id_rejected(self):
        rc,_=self.g.fence_round(self.r,'T1');self.assertFalse(self.g.check_fence(rc,'T2'))
    def test_32_integrity_of_policy(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['policy_id']='0'*64
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_33_revoke_tamper_signature(self):
        rc,_=self.g.fence_round(self.r,'T1');rc['event']['user_signature']='AAAA'
        self.assertFalse(self.g.check_fence(rc,'T1'))
    def test_35_conflicting_registration_fails(self):
        alt=dict(self.tx);alt['payee']='different'
        with self.assertRaises(ValueError):self.g.register_transaction(alt)

    def test_36_unregistered_transaction_rejected(self):
        t=new_txn('NEW','acct','payee',100)
        e=signed_event('REVOKE',t,self.uk)
        self.assertIsNone(self.g.fence_round(e,'NEW')[0])

    def test_37_cross_reboot_registry_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as d:
            g=FenceGroup(1,self.uk.public_key(),self.bk.public_key(),keys=self.keys[:4],db_dir=d)
            g.register_transaction(self.tx);g.close()
            g=FenceGroup(1,self.uk.public_key(),self.bk.public_key(),keys=self.keys[:4],db_dir=d)
            try:
                alt=dict(self.tx);alt['amount_minor']=999
                with self.assertRaises(ValueError):g.register_transaction(alt)
            finally:g.close()

    def test_38_commit_path_unchanged(self):
        pq,_=self.g.prepare_round(self.c,'T1');fc,_=self.g.final_round(self.c,'T1',pq)
        self.assertTrue(self.g.check_final(fc,'T1'))

    def test_39_fence_one_ordinary_bad_witness_cannot_finalize_commit(self):
        rc,_=self.g.fence_round(self.r,'T1')
        self.assertTrue(self.g.check_fence(rc,'T1'))
        from xxxii_core import fence_signable
        from xxx_core import shahex,canon,b64
        from xxxi_core import msg
        bad_id=0
        votes=[]
        for i in range(self.g.policy.n):
            if i==bad_id:
                sig=b64(self.keys[i].sign(msg('PREPARE',self.g.policy_id,'T1',0,shahex(canon(self.c)))))
            else:sig=self.g.nodes[i].prepare(self.c,'T1',0)
            if sig:votes.append({'id':i,'signature':sig})
        self.assertLess(len(votes),self.g.policy.q)

    def test_40_f_plus_one_key_compromise_dual_signed_certificates(self):
        from xxxii_fuzz import negative_counterexample
        for f in (1,2):
            self.assertTrue(negative_counterexample(f)['dual_certificates'])

    def test_34_prepared_commit_same_tx_different_payee(self):
        pc,_=self.g.prepare_round(self.c,'T1');self.assertIsNotNone(pc)
        tx2=dict(self.tx);tx2['payee']='other'
        e=signed_event('REVOKE',tx2,self.uk)
        rc,_=self.g.fence_round(e,'T1')
        self.assertIsNone(rc)
        # A forged different-body revoke cannot override a registered COMMIT.
        fc,_=self.g.final_round(self.c,'T1',pc)
        self.assertTrue(self.g.check_final(fc,'T1'))

    def test_41_a_witness_refuses_prepare_and_final_for_withdrawal(self):
        # Revision 2: the withdrawal event may only be certified through FENCE.
        for i in range(self.g.policy.n):
            self.assertIsNone(self.g.nodes[i].prepare(self.r,'T1',0))
        from xxxi_core import msg
        from xxx_core import shahex,canon,b64
        votes=[{'id':i,'signature':b64(self.keys[i].sign(msg('PREPARE',self.g.policy_id,'T1',0,shahex(canon(self.r)))))}
               for i in range(self.g.policy.q)]
        forged_pqc=self.g.prepare_qc(self.r,0,votes)
        self.assertTrue(self.g.check_prepare_qc(forged_pqc,'T1'))
        for i in range(self.g.policy.n):
            self.assertIsNone(self.g.nodes[i].final(self.r,'T1',forged_pqc))
        rc,_=self.g.fence_round(self.r,'T1')
        self.assertTrue(self.g.check_fence(rc,'T1'))

    def test_42_v_still_accepts_both_values(self):
        from xxxi_core import RecoveryGroup
        g=RecoveryGroup(1,self.uk.public_key(),self.bk.public_key(),keys=self.keys[:4])
        try:
            pq,_=g.prepare_round(self.r,'T1');self.assertIsNotNone(pq)
            fc,_=g.final_round(self.r,'T1',pq);self.assertTrue(g.check_final(fc,'T1'))
        finally:g.close()

if __name__=='__main__':unittest.main()
