"""XXXII: transactional irrevocable REVOKE fence, backed by q distinct Ed25519 witnesses.

Research simulator, NOT deployable banking/consensus software. The fast fence receipt
is an *irreversible per-transaction veto*; a failed request is not accepted.
The COMMIT gate remains the XXXI two-phase prepare+final path. Fully decided
payments cannot be undone here. Honest witness vote/fence durability is assumed.
"""
from pathlib import Path
import json
from cryptography.exceptions import InvalidSignature
from xxx_core import canon, shahex, b64, unb64, verify_event, new_txn
from xxxi_core import RecoveryGroup, RecoveryWitness, msg

FENCE_PREFIX = b'BANK-XXXII-REVOKE-FENCE-v1\0'
FENCE_VERSION = 'XXXII.1'


def fence_signable(policy_id, txid, event):
    # Domain separation from PREPARE, FINAL, VIEW and user REVOKE messages.
    return FENCE_PREFIX + canon(dict(policy_id=policy_id, txn_id=txid,
                                     event_sha256=shahex(canon(event))))


class FenceWitness(RecoveryWitness):
    def __init__(self, group, wid, key, db_path):
        super().__init__(group, wid, key, db_path)
        self.db.execute('CREATE TABLE IF NOT EXISTS fences(txid TEXT PRIMARY KEY, '
                        'event_hash TEXT NOT NULL, signature TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS txbind(txid TEXT PRIMARY KEY, tx_hash TEXT NOT NULL)')

    def fence(self, event, txid):
        g = self.group
        if (not g.check_event(event, txid) or event['kind'] != 'REVOKE'):
            return None
        digest = shahex(canon(event))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            prior = self.db.execute('SELECT event_hash,signature FROM fences WHERE txid=?',
                                    (txid,)).fetchone()
            if prior:
                self.db.execute('COMMIT')
                return prior[1] if prior[0] == digest else None
            # A witnessed, irreversible COMMIT FINAL vote must never be erased.
            finals = self.db.execute('SELECT digest FROM votes WHERE txid=? AND stage=?',
                                     (txid, 'FINAL')).fetchall()
            if any(r[0] != digest for r in finals):
                self.db.execute('COMMIT')
                return None
            sig = b64(self.key.sign(fence_signable(g.policy_id, txid, event)))
            self.db.execute('INSERT INTO fences VALUES(?,?,?)', (txid,digest,sig))
            self.db.execute('COMMIT')
            return sig
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def prepare(self, event, txid, view, view_cert=None):
        # Revision 2: variant A runs PREPARE/FINAL for execution events only.
        # The payer's withdrawal is accepted solely through fence(); the
        # restriction is enforced here, at the witness, not at the collector.
        if not isinstance(event, dict) or event.get('kind') != 'COMMIT':
            return None
        if self.db.execute('SELECT 1 FROM fences WHERE txid=?', (txid,)).fetchone():
            return None
        return super().prepare(event, txid, view, view_cert)

    def final(self, event, txid, pqc):
        # Retain XXXI's transactional handling; insert irrevocable fence check
        # WITHIN the same SQLite BEGIN IMMEDIATE transaction as the FINAL vote.
        g = self.group
        if not isinstance(event, dict) or event.get('kind') != 'COMMIT': return None
        if not g.check_prepare_qc(pqc,txid) or pqc['event'] != event: return None
        view = pqc['view']; digest=shahex(canon(event))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            v,lock = self.state(txid)
            own = self.db.execute('SELECT digest FROM votes WHERE txid=? AND view=? AND stage=?',
                                  (txid,view,'PREPARE')).fetchone()
            old = self.db.execute('SELECT digest,signature FROM votes WHERE txid=? AND view=? AND stage=?',
                                  (txid,view,'FINAL')).fetchone()
            barrier = self.db.execute('SELECT event_hash FROM fences WHERE txid=?',(txid,)).fetchone()
            if barrier is not None and barrier[0] != digest:
                self.db.execute('COMMIT');return None
            if v != view or own is None or own[0] != digest:
                self.db.execute('COMMIT');return None
            if lock is not None and lock['event'] != event:
                self.db.execute('COMMIT');return None
            if old:
                self.db.execute('COMMIT');return old[1] if old[0] == digest else None
            s=b64(self.key.sign(msg('FINAL',g.policy_id,txid,view,digest)))
            self._putstate(txid,view,pqc)
            self.db.execute('INSERT INTO votes VALUES(?,?,?,?,?)',
                            (txid,view,'FINAL',digest,s))
            self.db.execute('COMMIT');return s
        except BaseException:
            self.db.execute('ROLLBACK'); raise


class FenceGroup(RecoveryGroup):
    def register_transaction(self, tx):
        """Privileged setup step. Binds txid to a fixed exact body on every witness disk.
        Assumes trusted intake/registration; does not establish real bank consent.
        """
        required={'txn_id','account','payee','amount_minor','currency'}
        if not isinstance(tx,dict) or set(tx)!=required:
            raise ValueError('invalid transaction fields')
        new_txn(tx['txn_id'],tx['account'],tx['payee'],tx['amount_minor'],tx['currency'])
        txid=tx['txn_id']; digest=shahex(canon(tx))
        if txid in self.registered and self.registered[txid]!=digest:
            raise ValueError('transaction id already registered with different body')
        for node in self.nodes:
            node.db.execute('BEGIN IMMEDIATE')
            try:
                old=node.db.execute('SELECT tx_hash FROM txbind WHERE txid=?',(txid,)).fetchone()
                if old and old[0]!=digest:
                    node.db.execute('COMMIT')
                    raise ValueError('disk-bound transaction hash mismatch')
                if old is None:
                    node.db.execute('INSERT INTO txbind VALUES(?,?)',(txid,digest))
                node.db.execute('COMMIT')
            except BaseException:
                if node.db.in_transaction:node.db.execute('ROLLBACK')
                raise
        self.registered[txid]=digest

    def check_event(self,event,txid):
        try:
            return (super().check_event(event,txid) and txid in self.registered
                    and self.registered[txid]==shahex(canon(event['tx'])))
        except (ValueError,TypeError,KeyError):return False

    def __init__(self, f, user_pub, bank_pub, keys=None, db_dir=None):
        super().__init__(f,user_pub,bank_pub,keys=keys,db_dir=db_dir)
        for node in self.nodes:node.close()
        self.registered={}
        self.nodes=[FenceWitness(self,i,k,
                    str(Path(db_dir)/f'w_{i}.db') if db_dir else ':memory:')
                    for i,k in enumerate(self.keys)]

    def fence_round(self, event, txid, order=None, offline=(), stop_at_q=True):
        if not self.check_event(event,txid) or event['kind'] != 'REVOKE':
            return None,0
        votes=[];contacted=0
        for i in (range(self.policy.n) if order is None else order):
            contacted+=1
            if i in offline:continue
            sig=self.nodes[i].fence(event,txid)
            if sig:votes.append({'id':i,'signature':sig})
            if stop_at_q and len(votes)>=self.policy.q:break
        cert=(dict(version=FENCE_VERSION, policy_id=self.policy_id, event=event,
                   votes=votes[:self.policy.q]) if len(votes)>=self.policy.q else None)
        return cert, contacted

    def check_fence(self, cert, txid):
        try:
            if (not isinstance(cert,dict) or set(cert)!=
                {'version','policy_id','event','votes'}):return False
            if cert['version']!=FENCE_VERSION or cert['policy_id']!=self.policy_id:return False
            event=cert['event']
            if not self.check_event(event,txid) or event['kind']!='REVOKE':return False
            votes=cert['votes']
            if not isinstance(votes,list) or len(votes)<self.policy.q:return False
            seen=set()
            for r in votes:
                if not isinstance(r,dict) or set(r)!={'id','signature'}:return False
                i=r['id']
                if type(i)!=int or i not in self.pubs or i in seen:return False
                seen.add(i)
                self.pubs[i].verify(unb64(r['signature']),
                                    fence_signable(self.policy_id,txid,event))
            return True
        except (InvalidSignature, TypeError, ValueError,KeyError,AttributeError):return False

    def check_exclusion(self,commit_cert,fence_cert,txid):
        # Detect conflict if both appear (indicates broken trust or disk rollback).
        return dict(commit_valid=self.check_final(commit_cert,txid),
                    revoke_valid=self.check_fence(fence_cert,txid),
                    contradiction=(self.check_final(commit_cert,txid) and
                                   self.check_fence(fence_cert,txid)))
