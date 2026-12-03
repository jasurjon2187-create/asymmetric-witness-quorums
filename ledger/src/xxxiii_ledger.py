"""XXXIII experimental bank-ledger gate; NOT deployable financial software.

Terminal witness COMMIT (XXXI FINAL-QC) or REVOKE (XXXII FENCE-QC)
certificates feed a SQLite ACID ledger. Safety is conditional on prior XXXI/XXXII
witness protocol assumptions, pinned public keys, nonrollback DB, honest ledger,
and valid settlement inside this LOCAL SQLite model only.

The FULL vs REF outbox difference concerns *LOCAL persisted payload only*;
relay dispatch emits identical full evidence for both variants.
"""
from __future__ import annotations
import json, sqlite3, hashlib
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import canon, shahex, b64, unb64, verify_event, pub_raw
from xxxi_core import VERSION as XXXI_VERSION, msg, status_signable
from xxxii_core import FENCE_VERSION, fence_signable

RECEIPT_DOMAIN=b'BANK-XXXIII-LOCAL-LEDGER-RECEIPT-v1\0'


class CertificateVerifier:
    """Read-only verifier: PUBLIC keys only, no witness database or signing keys."""
    def __init__(self, policy_id, n, q, user_pub, bank_pub, witness_pubs):
        assert n == len(witness_pubs) and q > n//2
        self.policy_id, self.n, self.q = policy_id, n, q
        self.user_pub, self.bank_pub = user_pub, bank_pub
        self.witness_pubs=dict(witness_pubs)

    def _votes(self, stage, txid, view, event, votes):
        if not isinstance(votes,list) or len(votes)<self.q: return False
        seen=set();digest=shahex(canon(event))
        try:
            for row in votes:
                if type(row)!=dict or set(row)!={'id','signature'}:return False
                idx=row['id']
                if type(idx)!=int or idx in seen or idx not in self.witness_pubs:return False
                seen.add(idx)
                self.witness_pubs[idx].verify(unb64(row['signature']),
                                              msg(stage,self.policy_id,txid,view,digest))
            return True
        except (ValueError,KeyError,TypeError,InvalidSignature,AttributeError):return False

    def verify(self, cert, kind, tx):
        try:
            if type(cert)!=dict or type(tx)!=dict or kind not in ('COMMIT','REVOKE'):return False
            ev=cert['event'];txid=tx['txn_id']
            if type(ev)!=dict or ev['kind']!=kind or ev['tx']!=tx:return False
            if not verify_event(ev,self.user_pub,self.bank_pub):return False
            if cert['policy_id']!=self.policy_id:return False
            if kind=='COMMIT':
                if set(cert)!={'version','policy_id','view','event','prepare_qc','votes'}:return False
                if cert['version']!=XXXI_VERSION:return False
                view=cert['view'];pqc=cert['prepare_qc']
                if type(view)!=int or view!=0 or type(pqc)!=dict:return False  # v>0 requires separate VIEW bundle; unsupported in XXXIII
                if (set(pqc)!={'version','policy_id','view','event','votes'} or
                   pqc['version']!=XXXI_VERSION or pqc['policy_id']!=self.policy_id or
                   pqc['view']!=view or pqc['event']!=ev):return False
                return (self._votes('PREPARE',txid,view,ev,pqc['votes']) and
                        self._votes('FINAL',txid,view,ev,cert['votes']))
            else:
                if set(cert)!={'version','policy_id','event','votes'}:return False
                if cert['version']!=FENCE_VERSION:return False
                votes=cert['votes'];seen=set()
                if not isinstance(votes,list) or len(votes)<self.q:return False
                for row in votes:
                    if type(row)!=dict or set(row)!={'id','signature'}:return False
                    idx=row['id']
                    if type(idx)!=int or idx not in self.witness_pubs or idx in seen:return False
                    seen.add(idx)
                    self.witness_pubs[idx].verify(unb64(row['signature']),
                        fence_signable(self.policy_id,txid,ev))
                return True
        except (InvalidSignature,ValueError,TypeError,KeyError,AttributeError):return False

    # ------------------------------------------------------------------
    # Execution certificates of any view (audit and forensics). The ledger
    # itself applies view-0 execution certificates only (verify above, fail
    # closed); a certificate formed after a view change is checked here
    # together with the VIEW certificate that justified its view.
    def _final_any_view(self, cert, tx):
        ev=cert['event'];txid=tx['txn_id']
        if type(ev)!=dict or ev.get('kind')!='COMMIT' or ev.get('tx')!=tx:return False
        if not verify_event(ev,self.user_pub,self.bank_pub):return False
        if cert['policy_id']!=self.policy_id:return False
        if set(cert)!={'version','policy_id','view','event','prepare_qc','votes'}:return False
        if cert['version']!=XXXI_VERSION:return False
        view=cert['view'];pqc=cert['prepare_qc']
        if type(view)!=int or view<0 or type(pqc)!=dict:return False
        if (set(pqc)!={'version','policy_id','view','event','votes'} or
           pqc['version']!=XXXI_VERSION or pqc['policy_id']!=self.policy_id or
           pqc['view']!=view or pqc['event']!=ev):return False
        return (self._votes('PREPARE',txid,view,ev,pqc['votes']) and
                self._votes('FINAL',txid,view,ev,cert['votes']))

    def _lock_ok(self, lock, tx, below):
        """A lock is a PREPARE certificate of an earlier view for an event of the
        registered transaction, with valid principal signatures."""
        if type(lock)!=dict or set(lock)!={'version','policy_id','view','event','votes'}:return False
        if lock['version']!=XXXI_VERSION or lock['policy_id']!=self.policy_id:return False
        v=lock['view'];ev=lock['event']
        if type(v)!=int or v<0 or v>=below:return False
        if type(ev)!=dict or ev.get('tx')!=tx or ev.get('kind') not in ('COMMIT','REVOKE'):return False
        if not verify_event(ev,self.user_pub,self.bank_pub):return False
        return self._votes('PREPARE',tx['txn_id'],v,ev,lock['votes'])

    def verify_view_cert(self, vc, tx, view):
        try:
            if (type(vc)!=dict or set(vc)!={'version','policy_id','target_view','reports'} or
                    vc['version']!=XXXI_VERSION or vc['policy_id']!=self.policy_id or
                    type(view)!=int or view<=0 or vc['target_view']!=view):return False
            reports=vc['reports'];seen=set()
            if not isinstance(reports,list) or len(reports)<self.q:return False
            for r in reports:
                if type(r)!=dict or set(r)!={'id','target_view','lock','signature'}:return False
                i=r['id']
                if type(i)!=int or i not in self.witness_pubs or i in seen or r['target_view']!=view:return False
                seen.add(i)
                if r['lock'] is not None and not self._lock_ok(r['lock'],tx,view):return False
                self.witness_pubs[i].verify(unb64(r['signature']),
                                            status_signable(self.policy_id,tx['txn_id'],view,r['lock']))
            return True
        except (InvalidSignature,ValueError,TypeError,KeyError,AttributeError):return False

    @staticmethod
    def safe_event(vc):
        """Event forced by a verified VIEW certificate (None if no lock); raises
        ValueError for contradictory strongest locks."""
        locks=[r['lock'] for r in vc['reports'] if r['lock'] is not None]
        if not locks:return None
        top=max(l['view'] for l in locks)
        strongest=[l for l in locks if l['view']==top]
        if len({shahex(canon(l['event'])) for l in strongest})!=1:
            raise ValueError('contradictory lock certificates')
        return strongest[0]['event']

    def verify_execution(self, cert, tx, view_cert=None):
        """'VALID', 'INVALID' or 'MISSING_VIEW_EVIDENCE'. View 0 needs no VIEW
        certificate (and accepts none); a higher view needs the VIEW certificate
        for that view, whose forced value must be the certified event."""
        try:
            if type(cert)!=dict or type(tx)!=dict or not self._final_any_view(cert,tx):return 'INVALID'
            view=cert['view']
            if view==0:
                return 'VALID' if view_cert is None else 'INVALID'
            if view_cert is None:return 'MISSING_VIEW_EVIDENCE'
            if not self.verify_view_cert(view_cert,tx,view):return 'INVALID'
            forced=self.safe_event(view_cert)
            if forced is not None and canon(forced)!=canon(cert['event']):return 'INVALID'
            return 'VALID'
        except (InvalidSignature,ValueError,TypeError,KeyError,AttributeError):return 'INVALID'


def from_group(group):
    return CertificateVerifier(group.policy_id,group.policy.n,group.policy.q,
                               group.user_pub,group.bank_pub,group.pubs)


class LocalLedger:
    def __init__(self, db_path, verifier, ledger_signer, mode='REF', starting_account='A', starting_balance=10_000_000):
        if mode not in ('FULL','REF','NONE'):raise ValueError('bad mode')
        self.path=str(db_path);self.verifier=verifier;self.signer=ledger_signer;self.mode=mode
        self.db=sqlite3.connect(self.path,isolation_level=None,timeout=10,check_same_thread=False)
        self.db.execute('PRAGMA busy_timeout=10000')
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('CREATE TABLE IF NOT EXISTS accounts(account TEXT PRIMARY KEY,balance INTEGER NOT NULL CHECK(balance>=0))')
        self.db.execute('CREATE TABLE IF NOT EXISTS registered(txid TEXT PRIMARY KEY, tx_json TEXT NOT NULL,tx_hash TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS ledger_entries(seq INTEGER PRIMARY KEY AUTOINCREMENT,txid TEXT NOT NULL UNIQUE, kind TEXT NOT NULL CHECK(kind IN (\'COMMIT\',\'REVOKE\')),cert_sha TEXT NOT NULL,cert_json TEXT NOT NULL,receipt_json TEXT NOT NULL,FOREIGN KEY(txid) REFERENCES registered(txid))')
        self.db.execute('CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT,txid TEXT NOT NULL UNIQUE,payload_json TEXT NOT NULL,delivered INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(txid) REFERENCES ledger_entries(txid))')
        if starting_account is not None:
            self.db.execute('INSERT OR IGNORE INTO accounts(account,balance) VALUES(?,?)',(starting_account,starting_balance))

    def register(self, tx):
        raw=canon(tx).decode(); digest=shahex(canon(tx))
        if set(tx)!={'txn_id','account','payee','amount_minor','currency'} or not tx['txn_id']:
            raise ValueError('invalid transaction')
        self.db.execute('INSERT OR IGNORE INTO registered VALUES(?,?,?)',(tx['txn_id'],raw,digest))
        r=self.db.execute('SELECT tx_hash FROM registered WHERE txid=?',(tx['txn_id'],)).fetchone()
        if r[0]!=digest:raise ValueError('transaction id rebind')

    def apply(self, cert, kind, *, fault=None):
        """A valid terminal witness certificate is immutable external authority.
        All LOCAL balance, event, receipt and outbox writes are atomic.
        """
        try: tx=cert['event']['tx'];txid=tx['txn_id']
        except (KeyError,TypeError):return 'INVALID_CERT'
        if kind not in ('COMMIT','REVOKE') or not self.verifier.verify(cert,kind,tx):
            return 'INVALID_CERT'
        serialized=canon(cert).decode(); digest=shahex(canon(cert));txhash=shahex(canon(tx))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            registered=self.db.execute('SELECT tx_hash FROM registered WHERE txid=?',(txid,)).fetchone()
            if registered is None or registered[0]!=txhash:
                self.db.execute('COMMIT');return 'UNREGISTERED'
            existing=self.db.execute('SELECT kind,cert_sha,receipt_json FROM ledger_entries WHERE txid=?',(txid,)).fetchone()
            if existing:
                self.db.execute('COMMIT')
                if existing[0]==kind and existing[1]==digest:return 'ALREADY_'+('COMMITTED' if kind=='COMMIT' else 'REVOKED')
                return 'CONFLICT_EXISTING_DECISION'
            if kind=='COMMIT':
                r=self.db.execute('SELECT balance FROM accounts WHERE account=?',(tx['account'],)).fetchone()
                if r is None or r[0]<tx['amount_minor']:
                    self.db.execute('COMMIT');return 'INSUFFICIENT_FUNDS'
                bal=r[0]-tx['amount_minor']
                self.db.execute('UPDATE accounts SET balance=? WHERE account=?',(bal,tx['account']))
            else:
                r=self.db.execute('SELECT balance FROM accounts WHERE account=?',(tx['account'],)).fetchone()
                if r is None:
                    self.db.execute('COMMIT');return 'UNKNOWN_ACCOUNT'
                bal=r[0]
            if fault=='hard_exit_after_balance':
                import os;os._exit(77)  # unconditional child-process abort inside write transaction
            if fault=='after_balance':raise RuntimeError('FAULT_AFTER_BALANCE')
            # SQLite sequence is LOCAL ledger ordering only, not global/WAN event time.
            self.db.execute('INSERT INTO ledger_entries(txid,kind,cert_sha,cert_json,receipt_json) VALUES(?,?,?,?,?)',
                            (txid,kind,digest,serialized,'PENDING'))
            seq=self.db.execute('SELECT seq FROM ledger_entries WHERE txid=?',(txid,)).fetchone()[0]
            receipt_body=dict(version='XXXIII.1',policy_id=self.verifier.policy_id,
                seq=seq,txid=txid,kind=kind,tx_sha256=txhash,cert_sha256=digest,
                local_balance_after=bal,local_outcome='LOCAL_COMMITTED' if kind=='COMMIT' else 'LOCAL_REVOKED')
            sig=b64(self.signer.sign(RECEIPT_DOMAIN+canon(receipt_body)))
            receipt={'body':receipt_body,'signature':sig}
            receipt_raw=canon(receipt).decode()
            self.db.execute('UPDATE ledger_entries SET receipt_json=? WHERE txid=?',(receipt_raw,txid))
            if fault=='after_entry':raise RuntimeError('FAULT_AFTER_ENTRY')
            if self.mode=='FULL':
                payload=dict(txid=txid,receipt=receipt,certificate=cert)
            else:
                payload=dict(txid=txid,receipt_sha256=shahex(canon(receipt)),cert_sha256=digest)
            if self.mode!='NONE':
                self.db.execute('INSERT INTO outbox(txid,payload_json) VALUES(?,?)',(txid,canon(payload).decode()))
            if fault=='hard_exit_after_outbox':
                import os;os._exit(77)
            if fault=='after_outbox':raise RuntimeError('FAULT_AFTER_OUTBOX')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise
        if fault=='hard_exit_after_commit':
            import os;os._exit(77)
        if fault=='after_commit_before_reply':raise RuntimeError('FAULT_AFTER_COMMIT_BEFORE_REPLY')
        return 'COMMITTED' if kind=='COMMIT' else 'REVOKED'

    def rows(self):return self.db.execute('SELECT COUNT(*) FROM ledger_entries').fetchone()[0]
    def balance(self,account='A'):return self.db.execute('SELECT balance FROM accounts WHERE account=?',(account,)).fetchone()[0]
    def outbox_bytes(self):
        return self.db.execute('SELECT COALESCE(SUM(LENGTH(CAST(payload_json AS BLOB))),0) FROM outbox').fetchone()[0]
    def pending(self):return self.db.execute('SELECT id,txid,payload_json FROM outbox WHERE delivered=0 ORDER BY id').fetchall()
    def get_evidence(self,txid):
        row=self.db.execute('SELECT cert_json,receipt_json FROM ledger_entries WHERE txid=?',(txid,)).fetchone()
        return None if not row else {'txid':txid,'certificate':json.loads(row[0]),'receipt':json.loads(row[1])}
    def close(self):self.db.close()


def verify_evidence(package, verifier, receipt_public):
    try:
        if set(package)!={'txid','certificate','receipt'}:return False
        cert,rc=package['certificate'],package['receipt']
        body=rc['body'];signature=rc['signature']
        if set(rc)!={'body','signature'} or set(body)!={'version','policy_id','seq','txid','kind','tx_sha256','cert_sha256','local_balance_after','local_outcome'}:return False
        if body['version']!='XXXIII.1' or body['policy_id']!=verifier.policy_id:return False
        tx=cert['event']['tx']
        if not (package['txid']==body['txid']==tx['txn_id']):return False
        if body['kind'] not in ('COMMIT','REVOKE'):return False
        if body['cert_sha256']!=shahex(canon(cert)) or body['tx_sha256']!=shahex(canon(tx)):return False
        if body['local_outcome']!=('LOCAL_COMMITTED' if body['kind']=='COMMIT' else 'LOCAL_REVOKED'):return False
        if not verifier.verify(cert,body['kind'],tx):return False
        receipt_public.verify(unb64(signature), RECEIPT_DOMAIN+canon(body))
        return True
    except (ValueError,KeyError,TypeError,AttributeError,InvalidSignature):return False


class EvidenceSink:
    """A second database: independently preserves published cryptographic package.
    Idempotent effects; repeated deliveries are still possible.
    """
    def __init__(self,path,verifier,receipt_public):
        self.db=sqlite3.connect(str(path),isolation_level=None)
        self.db.execute('CREATE TABLE IF NOT EXISTS inbox(txid TEXT PRIMARY KEY,packet_json TEXT NOT NULL,packet_hash TEXT NOT NULL)')
        self.verifier=verifier;self.receipt_public=receipt_public
    def deliver(self,p):
        if not verify_evidence(p,self.verifier,self.receipt_public):return 'INVALID'
        raw=canon(p).decode();h=shahex(canon(p));txid=p['txid']
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT packet_hash FROM inbox WHERE txid=?',(txid,)).fetchone()
            if row:
                self.db.execute('COMMIT');return 'DUPLICATE' if row[0]==h else 'CONFLICT'
            self.db.execute('INSERT INTO inbox VALUES(?,?,?)',(txid,raw,h))
            self.db.execute('COMMIT');return 'DELIVERED'
        except BaseException:
            self.db.execute('ROLLBACK');raise
    def count(self):return self.db.execute('SELECT COUNT(*) FROM inbox').fetchone()[0]
    def close(self):self.db.close()


def relay_one(ledger,sink,*,lose_ack=False,selected_txid=None):
    """Return NONE when no pending rows; may intentionally lose ACK after publish."""
    # Tests may target one id to isolate fault cases; default uses strict FIFO.
    if selected_txid is None:
        batch=ledger.pending()
    else:
        batch=ledger.db.execute('SELECT id,txid,payload_json FROM outbox WHERE delivered=0 AND txid=?',
                                (selected_txid,)).fetchall()
    if not batch:return 'EMPTY'
    eid,txid,raw=batch[0];stored=json.loads(raw)
    if ledger.mode=='FULL':packet={k:stored[k] for k in ('txid','receipt','certificate')}
    elif ledger.mode=='REF':
        packet=ledger.get_evidence(txid)
        if packet is None:return 'MISSING_EVIDENCE'
        if (stored['cert_sha256']!=shahex(canon(packet['certificate'])) or
            stored['receipt_sha256']!=shahex(canon(packet['receipt']))):return 'HASH_MISMATCH'
    else:return 'NOT_SUPPORTED'
    result=sink.deliver(packet)
    if result not in ('DELIVERED','DUPLICATE'):return result
    if lose_ack:return 'ACK_LOST'
    ledger.db.execute('UPDATE outbox SET delivered=1 WHERE id=?',(eid,))
    return result
