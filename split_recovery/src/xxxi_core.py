"""XXXI: educational signed prepare/precommit with certificate-aware view changes.

NOT PBFT/Tendermint/HotStuff implementation. This is a sequential, single-process
model with persistent witness vote/lock state and separately verifiable signatures.
Only conditional progress is demonstrated. Real-world deployment is NOT supported.
"""
import base64
import json
import sqlite3
import hashlib
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import (canon, shahex, b64, unb64, pub_raw, verify_event, signed_event, new_txn,
                      QuorumPolicy)

PREFIX = b'BANK-XXXI-STAGE-v1\0'
VERSION='XXXI.1'


def msg(stage, policy_id, txid, view, digest):
    return PREFIX + canon(dict(stage=stage, policy_id=policy_id, txid=txid,
                               view=view, digest=digest))


def status_signable(policy_id, txid, target_view, lock):
    # Include full authenticated lock proof; no reliance on a standalone unsigned digest.
    return msg('VIEW',policy_id,txid,target_view, shahex(canon(lock)))


class RecoveryGroup:
    def __init__(self, f, user_pub, bank_pub, keys=None, db_dir=None):
        self.policy=QuorumPolicy(f)
        self.user_pub, self.bank_pub = user_pub,bank_pub
        keys=keys or [Ed25519PrivateKey.generate() for _ in range(self.policy.n)]
        if len(keys)!=self.policy.n: raise ValueError('wrong key count')
        self.keys=keys
        self.pubs={i:k.public_key() for i,k in enumerate(keys)}
        self.policy_id=shahex(canon(dict(version=VERSION,n=self.policy.n,q=self.policy.q,
          user=b64(pub_raw(user_pub)),bank=b64(pub_raw(bank_pub)),
          members={str(i):b64(pub_raw(k)) for i,k in self.pubs.items()})))
        if db_dir: Path(db_dir).mkdir(exist_ok=True,parents=True)
        self.nodes=[RecoveryWitness(self,i,k, str(Path(db_dir)/f'w_{i}.db') if db_dir else ':memory:')
                    for i,k in enumerate(keys)]

    def check_event(self,e,txid):
        return (isinstance(e,dict) and verify_event(e,self.user_pub,self.bank_pub)
                and e['tx']['txn_id']==txid)

    def check_votes(self,stage,txid,view,event,votes):
        try:
            if not isinstance(votes,list) or len(votes)<self.policy.q: return False
            digest=shahex(canon(event)); seen=set()
            for row in votes:
                if set(row)!={'id','signature'}: return False
                i=row['id']; sig=row['signature']
                if type(i)!=int or i not in self.pubs or i in seen: return False
                seen.add(i)
                self.pubs[i].verify(unb64(sig),msg(stage,self.policy_id,txid,view,digest))
            return True
        except (InvalidSignature, ValueError, TypeError, KeyError,AttributeError):
            return False

    def check_prepare_qc(self,qc,txid):
        try:
            return (qc['version']==VERSION and qc['policy_id']==self.policy_id
               and type(qc['view'])==int and qc['view']>=0
               and self.check_event(qc['event'],txid)
               and self.check_votes('PREPARE',txid,qc['view'],qc['event'],qc['votes']))
        except (KeyError,TypeError): return False

    def check_final(self,qc,txid):
        try:
            return (qc['version']==VERSION and qc['policy_id']==self.policy_id
                and type(qc['view'])==int and qc['view']>=0
                and self.check_prepare_qc(qc['prepare_qc'],txid)
                and qc['event']==qc['prepare_qc']['event']
                and qc['view']==qc['prepare_qc']['view']
                and self.check_votes('FINAL',txid,qc['view'],qc['event'],qc['votes']))
        except (KeyError,TypeError):return False

    def check_view_cert(self,cert,txid,view):
        try:
            if (cert['version']!=VERSION or cert['policy_id']!=self.policy_id or
                    cert['target_view']!=view or type(view)!=int or view<=0): return False
            reports=cert['reports']; seen=set()
            if len(reports)<self.policy.q:return False
            for report in reports:
                if set(report)!={'id','target_view','lock','signature'}:return False
                i=report['id']
                if type(i)!=int or i not in self.pubs or i in seen or report['target_view']!=view:return False
                seen.add(i)
                lock=report['lock']
                if lock is not None and (not self.check_prepare_qc(lock,txid) or lock['view']>=view):return False
                self.pubs[i].verify(unb64(report['signature']),
                                   status_signable(self.policy_id,txid,view,lock))
            return True
        except (InvalidSignature,ValueError,TypeError,KeyError,AttributeError):return False

    def safe_value(self,view_cert,txid,view):
        if not self.check_view_cert(view_cert,txid,view):raise ValueError('invalid view certificate')
        locks=[r['lock'] for r in view_cert['reports'] if r['lock'] is not None]
        if not locks:return None
        max_view=max(l['view'] for l in locks)
        strongest=[l for l in locks if l['view']==max_view]
        digests={shahex(canon(l['event'])) for l in strongest}
        if len(digests)!=1:
            # Could happen only after >f compromised keys or a broken trust premise.
            raise ValueError('contradictory lock certificates in one view')
        return strongest[0]['event']

    def prepare_qc(self,event,view,votes):
        return dict(version=VERSION,policy_id=self.policy_id,view=view,event=event,votes=votes)

    def final_qc(self,event,view,pqc,votes):
        return dict(version=VERSION,policy_id=self.policy_id,view=view,event=event,
                    prepare_qc=pqc,votes=votes)

    def prepare_round(self,event,txid,view=0,view_cert=None,order=None,offline=(),stop_at_q=True):
        signatures=[]; contacted=0
        for i in (range(self.policy.n) if order is None else order):
            contacted+=1
            if i in offline:continue
            s=self.nodes[i].prepare(event,txid,view,view_cert)
            if s:signatures.append({'id':i,'signature':s})
            if stop_at_q and len(signatures)>=self.policy.q:break
        cert=self.prepare_qc(event,view,signatures[:self.policy.q]) if len(signatures)>=self.policy.q else None
        return cert,contacted

    def final_round(self,event,txid,pqc,order=None,offline=(),stop_at_q=True):
        signatures=[]; contacted=0
        for i in (range(self.policy.n) if order is None else order):
            contacted+=1
            if i in offline:continue
            s=self.nodes[i].final(event,txid,pqc)
            if s:signatures.append({'id':i,'signature':s})
            if stop_at_q and len(signatures)>=self.policy.q:break
        cert=self.final_qc(event,pqc['view'],pqc,signatures[:self.policy.q]) if len(signatures)>=self.policy.q else None
        return cert,contacted

    def start_view(self,txid,view,order=None,offline=(),stop_at_q=True):
        reports=[]; contacted=0
        for i in (range(self.policy.n) if order is None else order):
            contacted+=1
            if i in offline:continue
            r=self.nodes[i].new_view(txid,view)
            if r:reports.append(r)
            if stop_at_q and len(reports)>=self.policy.q:break
        cert=(dict(version=VERSION,policy_id=self.policy_id,target_view=view,reports=reports)
              if len(reports)>=self.policy.q else None)
        return cert,contacted

    def check_recovery_bundle(self, final_qc, view_cert, txid):
        """Auditor checks a final QC AND the supplied new-view justification.

        It establishes compatibility, not that this exact view proof was the
        one actually delivered to each signer; PREPARE signatures do not bind
        its hash in this educational revision.
        """
        if not self.check_final(final_qc,txid):return False
        view=final_qc['view']
        if view==0:return view_cert is None
        try:
            if not self.check_view_cert(view_cert,txid,view):return False
            forced=self.safe_value(view_cert,txid,view)
            return forced is None or forced==final_qc['event']
        except (TypeError,ValueError,KeyError):return False

    def close(self):
        for n in self.nodes:n.close()


class RecoveryWitness:
    def __init__(self,group,wid,key,db_path):
        self.group,self.wid,self.key=group,wid,key
        self.db=sqlite3.connect(db_path,isolation_level=None)
        self.db.execute('PRAGMA busy_timeout=2000')
        self.db.execute('CREATE TABLE IF NOT EXISTS state(txid TEXT PRIMARY KEY, view INTEGER NOT NULL, lock_json TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS votes(txid TEXT, view INTEGER, stage TEXT, digest TEXT, '
                        'signature TEXT, PRIMARY KEY(txid,view,stage))')
        self.db.execute('CREATE TABLE IF NOT EXISTS reports(txid TEXT, view INTEGER, report_json TEXT, '
                        'PRIMARY KEY(txid,view))')

    def state(self,txid):
        row=self.db.execute('SELECT view,lock_json FROM state WHERE txid=?',(txid,)).fetchone()
        return (row[0],json.loads(row[1]) if row[1] else None) if row else (0,None)

    def _putstate(self,txid,view,lock):
        self.db.execute('INSERT INTO state(txid,view,lock_json) VALUES(?,?,?) ON CONFLICT(txid) '
                        'DO UPDATE SET view=excluded.view,lock_json=excluded.lock_json',
                        (txid,view,canon(lock).decode() if lock is not None else None))

    def prepare(self,event,txid,view,view_cert=None):
        g=self.group
        if type(view)!=int or view<0 or not g.check_event(event,txid):return None
        if view==0:
            if view_cert is not None:return None
        else:
            try:
                safe=g.safe_value(view_cert,txid,view)
                if safe is not None and safe!=event:return None
            except (TypeError,ValueError,KeyError):return None
        digest=shahex(canon(event))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            v,lock=self.state(txid)
            old=self.db.execute('SELECT digest,signature FROM votes WHERE txid=? AND view=? AND stage=?',
                                (txid,view,'PREPARE')).fetchone()
            if view<v or (view>0 and view!=v):
                self.db.execute('COMMIT');return None
            if lock is not None and lock['event']!=event:
                # A witness cannot drop a lock merely because another coordinator says so;
                # a newer valid view cert with a higher lock is needed.
                highest=g.safe_value(view_cert,txid,view) if view>0 else None
                if highest is None or highest!=event or highest['tx']['txn_id']!=txid:
                    self.db.execute('COMMIT');return None
                if max(r['lock']['view'] for r in view_cert['reports'] if r['lock'] is not None)<lock['view']:
                    self.db.execute('COMMIT');return None
            if old:
                self.db.execute('COMMIT');return old[1] if old[0]==digest else None
            s=b64(self.key.sign(msg('PREPARE',g.policy_id,txid,view,digest)))
            self.db.execute('INSERT INTO votes VALUES(?,?,?,?,?)',(txid,view,'PREPARE',digest,s))
            self.db.execute('COMMIT');return s
        except BaseException:
            self.db.execute('ROLLBACK');raise

    def final(self,event,txid,pqc):
        g=self.group
        if not g.check_prepare_qc(pqc,txid) or pqc['event']!=event:return None
        view=pqc['view'];digest=shahex(canon(event))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            v,lock=self.state(txid)
            own=self.db.execute('SELECT digest FROM votes WHERE txid=? AND view=? AND stage=?',
                                (txid,view,'PREPARE')).fetchone()
            old=self.db.execute('SELECT digest,signature FROM votes WHERE txid=? AND view=? AND stage=?',
                                (txid,view,'FINAL')).fetchone()
            if v!=view or own is None or own[0]!=digest:
                self.db.execute('COMMIT');return None
            if lock is not None and lock['event']!=event:
                self.db.execute('COMMIT');return None
            if old:
                self.db.execute('COMMIT');return old[1] if old[0]==digest else None
            s=b64(self.key.sign(msg('FINAL',g.policy_id,txid,view,digest)))
            self._putstate(txid,view,pqc)
            self.db.execute('INSERT INTO votes VALUES(?,?,?,?,?)',(txid,view,'FINAL',digest,s))
            self.db.execute('COMMIT');return s
        except BaseException:
            self.db.execute('ROLLBACK');raise

    def new_view(self,txid,view):
        if type(view)!=int or view<=0:return None
        self.db.execute('BEGIN IMMEDIATE')
        try:
            current,lock=self.state(txid)
            if view<current:
                self.db.execute('COMMIT');return None
            old=self.db.execute('SELECT report_json FROM reports WHERE txid=? AND view=?',(txid,view)).fetchone()
            if old:
                self.db.execute('COMMIT');return json.loads(old[0])
            s=b64(self.key.sign(status_signable(self.group.policy_id,txid,view,lock)))
            r=dict(id=self.wid,target_view=view,lock=lock,signature=s)
            self._putstate(txid,view,lock)
            self.db.execute('INSERT INTO reports VALUES(?,?,?)',(txid,view,canon(r).decode()))
            self.db.execute('COMMIT');return r
        except BaseException:
            self.db.execute('ROLLBACK');raise

    def close(self):self.db.close()
