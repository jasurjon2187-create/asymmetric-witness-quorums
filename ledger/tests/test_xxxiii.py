"""Security regression tests for synthetic, single-process XXXIII ledger, with real Ed25519."""
import unittest, tempfile, sqlite3, json, copy, os, sys, threading
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from xxx_core import new_txn,signed_event,canon,shahex,b64
from xxxii_core import FenceGroup
from xxxiii_ledger import (LocalLedger, EvidenceSink, CertificateVerifier, RECEIPT_DOMAIN,
                          from_group, verify_evidence, relay_one)

class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.u=Ed25519PrivateKey.generate();self.b=Ed25519PrivateKey.generate()
        self.l=Ed25519PrivateKey.generate()
        self.g=FenceGroup(1,self.u.public_key(),self.b.public_key(),db_dir=self.root/'w')
        self.v=from_group(self.g)
        self.db_path=self.root/'ledger.sqlite'
        self.db=LocalLedger(self.db_path,self.v,self.l,mode='REF',starting_balance=5000)
        self.txn_count=0
    def tearDown(self):
        self.db.close();self.g.close();self.tmp.cleanup()
    def certificate(self,kind='COMMIT',tx=None):
        if tx is None:
            self.txn_count+=1
            tx=new_txn(f'T{self.txn_count}','A','P',500)
        self.g.register_transaction(tx);self.db.register(tx)
        event=signed_event(kind,tx,self.u,bank_key=self.b if kind=='COMMIT' else None)
        if kind=='COMMIT':
            pq,_=self.g.prepare_round(event,tx['txn_id'])
            self.assertIsNotNone(pq)
            qc,_=self.g.final_round(event,tx['txn_id'],pq)
        else:qc,_=self.g.fence_round(event,tx['txn_id'])
        self.assertIsNotNone(qc)
        return qc
    def test_commit_happy(self):
        c=self.certificate();self.assertEqual(self.db.apply(c,'COMMIT'),'COMMITTED');self.assertEqual(self.db.balance(),4500)
    def test_revoke_happy(self):
        c=self.certificate('REVOKE');self.assertEqual(self.db.apply(c,'REVOKE'),'REVOKED');self.assertEqual(self.db.balance(),5000)
    def test_duplicate_commit_same_receipt(self):
        c=self.certificate();self.db.apply(c,'COMMIT');a=self.db.get_evidence(c['event']['tx']['txn_id']);self.assertEqual(self.db.apply(c,'COMMIT'),'ALREADY_COMMITTED');self.assertEqual(a,self.db.get_evidence(c['event']['tx']['txn_id']));self.assertEqual(self.db.rows(),1);self.assertEqual(self.db.balance(),4500)
    def test_duplicate_revoke(self):
        c=self.certificate('REVOKE');self.db.apply(c,'REVOKE');self.assertEqual(self.db.apply(c,'REVOKE'),'ALREADY_REVOKED');self.assertEqual(self.db.rows(),1)
    def test_external_revoke_excludes_new_commit_final(self):
        c=self.certificate('REVOKE');tx=c['event']['tx'];ce=signed_event('COMMIT',tx,self.u,bank_key=self.b)
        pq,_=self.g.prepare_round(ce,tx['txn_id']);self.assertIsNone(pq)
    def test_commit_final_excludes_fence(self):
        c=self.certificate();tx=c['event']['tx'];re=signed_event('REVOKE',tx,self.u)
        rc,_=self.g.fence_round(re,tx['txn_id']);self.assertIsNone(rc)
    def test_missing_vote(self):
        c=copy.deepcopy(self.certificate());c['votes'].pop();self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_repeated_vote(self):
        c=copy.deepcopy(self.certificate());c['votes'][1]=copy.deepcopy(c['votes'][0]);self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_modified_amount(self):
        c=copy.deepcopy(self.certificate());c['event']['tx']['amount_minor']+=1;self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_modified_payee(self):
        c=copy.deepcopy(self.certificate());c['event']['tx']['payee']='Attacker';self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_modified_final_signature(self):
        c=copy.deepcopy(self.certificate());c['votes'][0]['signature']='AAAA';self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_modified_prepare_signature(self):
        c=copy.deepcopy(self.certificate());c['prepare_qc']['votes'][0]['signature']='AAAA';self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_modified_bank_signature(self):
        c=copy.deepcopy(self.certificate());c['event']['bank_signature']='AAAA';self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_modified_user_signature(self):
        c=copy.deepcopy(self.certificate());c['event']['user_signature']='AAAA';self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_wrong_policy(self):
        c=copy.deepcopy(self.certificate());c['policy_id']='invalid';self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')
    def test_unregistered(self):
        c=self.certificate();self.db.db.execute('DELETE FROM registered WHERE txid=?',(c['event']['tx']['txn_id'],));self.assertEqual(self.db.apply(c,'COMMIT'),'UNREGISTERED')
    def test_rebind_rejected(self):
        c=self.certificate();tx=copy.deepcopy(c['event']['tx']);tx['payee']='Other'
        with self.assertRaises(ValueError):self.db.register(tx)
    def test_insufficient_funds_not_debited(self):
        tx=new_txn('COSTLY','A','P',10000);c=self.certificate(tx=tx)
        self.assertEqual(self.db.apply(c,'COMMIT'),'INSUFFICIENT_FUNDS');self.assertEqual(self.db.rows(),0);self.assertEqual(self.db.balance(),5000)
        # Critical research limitation: an external terminal grant now exists.
        re=signed_event('REVOKE',tx,self.u);rc,_=self.g.fence_round(re,tx['txn_id']);self.assertIsNone(rc)
    def test_reboot_idempotency(self):
        c=self.certificate();self.assertEqual(self.db.apply(c,'COMMIT'),'COMMITTED')
        self.db.close();self.db=LocalLedger(self.db_path,self.v,self.l,'REF')
        self.assertEqual(self.db.apply(c,'COMMIT'),'ALREADY_COMMITTED');self.assertEqual(self.db.balance(),4500)
    def test_before_balance_crash(self):
        c=self.certificate()
        # no actual fault available before debit; after balance is stronger rollback test.
        with self.assertRaises(RuntimeError):self.db.apply(c,'COMMIT',fault='after_balance')
        self.assertEqual((self.db.rows(),self.db.balance()),(0,5000))
    def test_after_entry_rollback(self):
        c=self.certificate()
        with self.assertRaises(RuntimeError):self.db.apply(c,'COMMIT',fault='after_entry')
        self.assertEqual((self.db.rows(),self.db.balance(),self.db.outbox_bytes()),(0,5000,0))
    def test_after_outbox_rollback(self):
        c=self.certificate()
        with self.assertRaises(RuntimeError):self.db.apply(c,'COMMIT',fault='after_outbox')
        self.assertEqual((self.db.rows(),self.db.balance(),self.db.outbox_bytes()),(0,5000,0))
    def test_after_commit_response_loss(self):
        c=self.certificate()
        with self.assertRaises(RuntimeError):self.db.apply(c,'COMMIT',fault='after_commit_before_reply')
        self.assertEqual(self.db.rows(),1);self.assertEqual(self.db.apply(c,'COMMIT'),'ALREADY_COMMITTED');self.assertEqual(self.db.balance(),4500)
    def test_receipt_verifies_without_witness_connection(self):
        c=self.certificate();self.db.apply(c,'COMMIT');p=self.db.get_evidence(c['event']['tx']['txn_id'])
        self.assertTrue(verify_evidence(p,self.v,self.l.public_key()))
    def test_receipt_wrong_signature(self):
        c=self.certificate();self.db.apply(c,'COMMIT');p=self.db.get_evidence(c['event']['tx']['txn_id']);p['receipt']['signature']='AAAA'
        self.assertFalse(verify_evidence(p,self.v,self.l.public_key()))
    def test_receipt_wrong_amount(self):
        c=self.certificate();self.db.apply(c,'COMMIT');p=self.db.get_evidence(c['event']['tx']['txn_id']);p['receipt']['body']['local_balance_after']=0
        self.assertFalse(verify_evidence(p,self.v,self.l.public_key()))
    def test_sink_delivery_and_duplicate(self):
        c=self.certificate();self.db.apply(c,'COMMIT')
        sink=EvidenceSink(self.root/'sink.sqlite',self.v,self.l.public_key())
        self.assertEqual(relay_one(self.db,sink,lose_ack=True),'ACK_LOST')
        self.assertEqual(sink.count(),1);self.assertEqual(relay_one(self.db,sink),'DUPLICATE');self.assertEqual(sink.count(),1)
        self.assertEqual(relay_one(self.db,sink),'EMPTY');sink.close()
    def test_sink_rejects_modified_packet(self):
        c=self.certificate();self.db.apply(c,'COMMIT');p=self.db.get_evidence(c['event']['tx']['txn_id']);p['receipt']['body']['seq']=999
        s=EvidenceSink(self.root/'sink.sqlite',self.v,self.l.public_key());self.assertEqual(s.deliver(p),'INVALID');s.close()
    def test_ref_fails_if_ledger_blob_corrupted(self):
        c=self.certificate();self.db.apply(c,'COMMIT');txid=c['event']['tx']['txn_id']
        self.db.db.execute('UPDATE ledger_entries SET cert_json=? WHERE txid=?',('{}',txid))
        s=EvidenceSink(self.root/'sink.sqlite',self.v,self.l.public_key())
        self.assertEqual(relay_one(self.db,s),'HASH_MISMATCH');s.close()
    def test_full_outbox_survives_corrupt_ledger_blob(self):
        self.db.close();self.db=LocalLedger(self.db_path,self.v,self.l,'FULL')
        c=self.certificate();self.db.apply(c,'COMMIT');txid=c['event']['tx']['txn_id']
        self.db.db.execute('UPDATE ledger_entries SET cert_json=? WHERE txid=?',('{}',txid))
        s=EvidenceSink(self.root/'sink.sqlite',self.v,self.l.public_key())
        self.assertEqual(relay_one(self.db,s),'DELIVERED');self.assertEqual(s.count(),1);s.close()
    def test_ref_and_full_external_packet_same_shape(self):
        c=self.certificate();self.db.apply(c,'COMMIT')
        p=self.db.get_evidence(c['event']['tx']['txn_id'])
        self.assertEqual(set(p),{'txid','certificate','receipt'})
    def test_cancellation_after_terminal_commit_before_local_payout_denied(self):
        c=self.certificate();re=signed_event('REVOKE',c['event']['tx'],self.u)
        rc,_=self.g.fence_round(re,c['event']['tx']['txn_id']);self.assertIsNone(rc)
        self.assertEqual(self.db.rows(),0);self.assertEqual(self.db.apply(c,'COMMIT'),'COMMITTED')
    def test_ledger_decision_conflict_is_not_double_debit(self):
        c=self.certificate();self.db.apply(c,'COMMIT')
        # fabricate (unreachable within f) opposite signed fence? certificate invalid
        fake={'version':'XXXII.1','policy_id':self.v.policy_id,'event':signed_event('REVOKE',c['event']['tx'],self.u),'votes':[]}
        self.assertEqual(self.db.apply(fake,'REVOKE'),'INVALID_CERT');self.assertEqual(self.db.rows(),1)

    def test_two_connections_same_tx_only_one_debit(self):
        c=self.certificate();self.db.register(c['event']['tx'])
        other=LocalLedger(self.db_path,self.v,self.l,'REF',starting_account=None)
        gate=threading.Barrier(3);results=[];errs=[]
        def work(ledger):
            try:gate.wait();results.append(ledger.apply(c,'COMMIT'))
            except Exception as e:errs.append(str(e))
        a=threading.Thread(target=work,args=(self.db,));b=threading.Thread(target=work,args=(other,))
        a.start();b.start();gate.wait();a.join();b.join()
        self.assertFalse(errs,errs)
        self.assertEqual(sorted(results),['ALREADY_COMMITTED','COMMITTED'])
        self.assertEqual(self.db.rows(),1);self.assertEqual(self.db.balance(),4500)
        other.close()

    def test_two_distinct_transactions_compete_for_funds(self):
        t1=new_txn('BIG1','A','P1',3000);t2=new_txn('BIG2','A','P2',3000)
        c1=self.certificate(tx=t1);c2=self.certificate(tx=t2)
        other=LocalLedger(self.db_path,self.v,self.l,'REF',starting_account=None)
        gate=threading.Barrier(3);results=[];errs=[]
        def work(ledger,cert):
            try:gate.wait();results.append(ledger.apply(cert,'COMMIT'))
            except Exception as e:errs.append(str(e))
        a=threading.Thread(target=work,args=(self.db,c1));b=threading.Thread(target=work,args=(other,c2))
        a.start();b.start();gate.wait();a.join();b.join()
        self.assertFalse(errs,errs)
        self.assertEqual(sorted(results),['COMMITTED','INSUFFICIENT_FUNDS'])
        self.assertEqual(self.db.rows(),1);self.assertEqual(self.db.balance(),2000)
        other.close()


    def test_signed_ledger_claim_does_not_prove_real_db_write(self):
        # Signed but FALSE local-ledger claim. An auditor cannot independently
        # deduce that the underlying SQLite mutation actually happened.
        cert=self.certificate()
        tx=cert['event']['tx']
        body=dict(version='XXXIII.1',policy_id=self.v.policy_id,seq=777,
            txid=tx['txn_id'],kind='COMMIT',tx_sha256=shahex(canon(tx)),
            cert_sha256=shahex(canon(cert)),local_balance_after=1234,
            local_outcome='LOCAL_COMMITTED')
        forged_claim={'body':body,'signature':b64(self.l.sign(RECEIPT_DOMAIN+canon(body)))}
        packet=dict(txid=tx['txn_id'],receipt=forged_claim,certificate=cert)
        self.assertTrue(verify_evidence(packet,self.v,self.l.public_key()))
        self.assertEqual(self.db.rows(),0)
        self.assertEqual(self.db.balance(),5000)

    def test_poison_ref_outbox_blocks_fifo_until_quarantine(self):
        one=self.certificate();two=self.certificate()
        self.db.apply(one,'COMMIT');self.db.apply(two,'COMMIT')
        txid=one['event']['tx']['txn_id']
        self.db.db.execute('UPDATE ledger_entries SET cert_json=? WHERE txid=?',('{}',txid))
        s=EvidenceSink(self.root/'sink.sqlite',self.v,self.l.public_key())
        self.assertEqual(relay_one(self.db,s),'HASH_MISMATCH')
        self.assertEqual(relay_one(self.db,s),'HASH_MISMATCH')
        self.assertEqual(s.count(),0)
        self.db.db.execute('UPDATE outbox SET delivered=2 WHERE txid=?',(txid,))
        self.assertEqual(relay_one(self.db,s),'DELIVERED')
        self.assertEqual(s.count(),1)
        s.close()

    def test_recovery_view_without_view_evidence_rejected(self):
        c=copy.deepcopy(self.certificate());c['view']=1;c['prepare_qc']['view']=1
        self.assertEqual(self.db.apply(c,'COMMIT'),'INVALID_CERT')

    def test_privacy_ref_outbox_contains_no_payee(self):
        c=self.certificate();self.db.apply(c,'COMMIT')
        raw=self.db.db.execute('SELECT payload_json FROM outbox').fetchone()[0]
        self.assertNotIn('payee',raw);self.assertLess(len(raw),500)
    def test_no_outbox_baseline_no_audit_message(self):
        self.db.close();self.db=LocalLedger(self.db_path,self.v,self.l,'NONE')
        c=self.certificate();self.assertEqual(self.db.apply(c,'COMMIT'),'COMMITTED');self.assertEqual(self.db.pending(),[])

if __name__=='__main__':unittest.main()
