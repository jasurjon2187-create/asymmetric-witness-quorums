"""XXX: synthetic per-transaction quorum certificate research prototype.

Security scope: authenticated user-signed requests, fixed witness membership,
independent durable witness vote storage, and <=f Byzantine witness keys.
No distributed consensus, physical-time finality, bank settlement, or deployment.
"""
from __future__ import annotations
import base64
import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

APPROVAL_DOMAIN = b'BANK-XXX-USER-APPROVAL-v1\0'
REVOKE_DOMAIN = b'BANK-XXX-USER-REVOKE-v1\0'
WITNESS_DOMAIN = b'BANK-XXX-WITNESS-VOTE-v1\0'
BANK_DOMAIN = b'BANK-XXX-EXECUTION-REQUEST-v1\0'
CERT_VERSION = 'XXX.1'


def canon(d):
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


def shahex(b):
    return hashlib.sha256(b).hexdigest()


def b64(b):
    return base64.b64encode(b).decode('ascii')


def unb64(s):
    return base64.b64decode(s, validate=True)


def pub_raw(key):
    if hasattr(key, 'public_key'):
        key = key.public_key()
    return key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


@dataclass(frozen=True)
class QuorumPolicy:
    f: int

    @property
    def n(self):
        return 3 * self.f + 1

    @property
    def q(self):
        return 2 * self.f + 1

    @property
    def min_intersection(self):
        return 2 * self.q - self.n


def new_txn(txn_id: str, account: str, payee: str, amount_minor: int, currency='UZS'):
    if not txn_id or not account or not payee or type(amount_minor) is not int or amount_minor <= 0:
        raise ValueError('invalid transaction')
    return dict(txn_id=txn_id, account=account, payee=payee,
                amount_minor=amount_minor, currency=currency)


def signed_event(kind: str, txn: dict, user_key: Ed25519PrivateKey, *,
                 bank_key: Ed25519PrivateKey | None = None, epoch: int = 1):
    if kind not in ('COMMIT', 'REVOKE'):
        raise ValueError('bad kind')
    if type(epoch) is not int or epoch < 1:
        raise ValueError('bad epoch')
    domain = APPROVAL_DOMAIN if kind == 'COMMIT' else REVOKE_DOMAIN
    user_sig = b64(user_key.sign(domain + canon({'tx':txn,'epoch':epoch})))
    event = dict(version=CERT_VERSION, kind=kind, tx=txn, epoch=epoch,
                 user_signature=user_sig, bank_signature=None)
    if kind == 'COMMIT':
        if bank_key is None:
            raise ValueError('COMMIT requires authenticated bank request')
        base = dict(event)
        base.pop('bank_signature')
        event['bank_signature'] = b64(bank_key.sign(BANK_DOMAIN + canon(base)))
    return event


def verify_event(event: dict, user_public: Ed25519PublicKey,
                 bank_public: Ed25519PublicKey) -> bool:
    try:
        if set(event) != {'version', 'kind', 'tx', 'epoch', 'user_signature', 'bank_signature'}:
            return False
        if event['version'] != CERT_VERSION or event['kind'] not in ('COMMIT', 'REVOKE'):
            return False
        tx = event['tx']
        if set(tx) != {'txn_id','account','payee','amount_minor','currency'}:
            return False
        if not all(isinstance(tx[k], str) and tx[k] for k in ('txn_id','account','payee','currency')):
            return False
        if type(tx['amount_minor']) is not int or tx['amount_minor'] <= 0:
            return False
        if type(event['epoch']) is not int or event['epoch'] < 1:
            return False
        domain = APPROVAL_DOMAIN if event['kind']=='COMMIT' else REVOKE_DOMAIN
        user_public.verify(unb64(event['user_signature']), domain + canon({'tx':tx,'epoch':event['epoch']}))
        if event['kind']=='COMMIT':
            if not isinstance(event['bank_signature'],str):
                return False
            base=dict(event)
            base.pop('bank_signature')
            bank_public.verify(unb64(event['bank_signature']),BANK_DOMAIN+canon(base))
        elif event['bank_signature'] is not None:
            return False
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature,AttributeError):
        return False


def vote_message(policy_id: str, event: dict):
    return WITNESS_DOMAIN + canon({'policy_id':policy_id, 'event_hash':shahex(canon(event))})


class Witness:
    """One SQL database per witness; key provided by an independent operator in a deployment."""
    def __init__(self, wid: int, key: Ed25519PrivateKey, db_path=':memory:', *, user_public=None, bank_public=None):
        self.wid, self.key = wid, key
        self.user_public, self.bank_public = user_public, bank_public
        self.conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
        self.conn.execute('PRAGMA busy_timeout=2000')
        self.conn.execute('CREATE TABLE IF NOT EXISTS votes '
                          '(policy_id TEXT NOT NULL, txid TEXT NOT NULL, event_hash TEXT NOT NULL, '
                          'vote BLOB NOT NULL, PRIMARY KEY(policy_id,txid))')

    def vote(self, event, policy_id, user_public, bank_public) -> Optional[str]:
        if (self.user_public is not None and pub_raw(user_public) != pub_raw(self.user_public)):
            return None
        if (self.bank_public is not None and pub_raw(bank_public) != pub_raw(self.bank_public)):
            return None
        if not verify_event(event, user_public, bank_public):
            return None
        txid = event['tx']['txn_id']
        eh = shahex(canon(event))
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            prior = self.conn.execute('SELECT event_hash,vote FROM votes WHERE policy_id=? AND txid=?',
                                      (policy_id, txid)).fetchone()
            if prior is not None:
                self.conn.execute('COMMIT')
                return b64(prior[1]) if prior[0] == eh else None
            sig = self.key.sign(vote_message(policy_id, event))
            self.conn.execute('INSERT INTO votes VALUES(?,?,?,?)',(policy_id,txid,eh,sig))
            self.conn.execute('COMMIT')
            return b64(sig)
        except BaseException:
            self.conn.execute('ROLLBACK')
            raise

    def faulty_vote(self, event, policy_id, user_public, bank_public):
        """Explicit adversarial mode, can sign two contradictory events."""
        if not verify_event(event, user_public, bank_public):
            return None
        return b64(self.key.sign(vote_message(policy_id, event)))

    def close(self):
        self.conn.close()


class WitnessGroup:
    def __init__(self, policy: QuorumPolicy, bank_public: Ed25519PublicKey,
                 user_public: Ed25519PublicKey, *, db_dir=None, keys=None):
        self.policy = policy
        self.bank_public = bank_public
        self.user_public = user_public
        if keys is None:
            keys = [Ed25519PrivateKey.generate() for _ in range(policy.n)]
        if len(keys) != policy.n:
            raise ValueError('bad witness set')
        self.keys = keys
        self.pub = {i: k.public_key() for i,k in enumerate(keys)}
        self.policy_id = shahex(canon(dict(version=CERT_VERSION,n=policy.n,q=policy.q,
                          witnesses={str(i):b64(pub_raw(self.pub[i])) for i in self.pub},
                          bank_key=b64(pub_raw(self.bank_public)), user_key=b64(pub_raw(self.user_public)))))
        if db_dir:
            Path(db_dir).mkdir(parents=True,exist_ok=True)
        self.nodes = [Witness(i,k, Path(db_dir)/f'witness_{i}.db' if db_dir else ':memory:',
                              user_public=user_public, bank_public=bank_public)
                       for i,k in enumerate(keys)]

    def solicit(self, event, user_public, order=None, *, offline=(), byzantine=(), broadcast=False):
        """Sequential local simulator. Never claim network/parallel latency from timings."""
        if pub_raw(user_public) != pub_raw(self.user_public):
            return dict(status='NO_QUORUM',certificate=None,contacted=0,signed=0,failed=0)
        order = list(range(self.policy.n)) if order is None else list(order)
        if sorted(order) != list(range(self.policy.n)):
            raise ValueError('order must be a permutation')
        votes, contacted, failures = [], 0, 0
        for i in order:
            contacted += 1
            if i in offline:
                failures += 1
                continue
            if i in byzantine:
                sig = self.nodes[i].faulty_vote(event, self.policy_id, user_public, self.bank_public)
            else:
                sig = self.nodes[i].vote(event, self.policy_id, user_public, self.bank_public)
            if sig is None:
                failures += 1
            else:
                votes.append({'id':i, 'sig':sig})
            if not broadcast and len(votes) >= self.policy.q:
                break
        cert = None
        if len(votes) >= self.policy.q:
            cert = dict(version=CERT_VERSION, policy_id=self.policy_id,
                        event=event, votes=votes[:self.policy.q])
        return dict(status='CERTIFIED' if cert else 'NO_QUORUM', certificate=cert,
                    contacted=contacted, signed=len(votes), failed=failures)

    def verify(self, certificate, user_public, *, require_kind=None, require_tx=None):
        try:
            if pub_raw(user_public) != pub_raw(self.user_public):
                return False
            if set(certificate) != {'version','policy_id','event','votes'}:
                return False
            if certificate['version'] != CERT_VERSION or certificate['policy_id'] != self.policy_id:
                return False
            event = certificate['event']
            if not verify_event(event,user_public,self.bank_public):
                return False
            if require_kind is not None and event['kind'] != require_kind:
                return False
            if require_tx is not None and event['tx'] != require_tx:
                return False
            votes=certificate['votes']
            if not isinstance(votes,list) or len(votes)<self.policy.q:
                return False
            seen=set()
            for item in votes:
                if set(item) != {'id','sig'}:
                    return False
                i=item['id']
                if type(i) is not int or i not in self.pub or i in seen:
                    return False
                seen.add(i)
                self.pub[i].verify(unb64(item['sig']), vote_message(self.policy_id,event))
            return True
        except (InvalidSignature,KeyError,ValueError,TypeError,AttributeError):
            return False

    def close(self):
        for node in self.nodes:
            node.close()


class GuardedLocalLedger:
    """Single-node local ledger commits only with valid quorum certificate.

    BANK's storage is trusted for unique insert in this class. This is NOT
    cross-bank settlement or protection from a bank bypassing the method.
    """
    def __init__(self, group, user_public):
        self.group, self.user_public = group,user_public
        self.conn=sqlite3.connect(':memory:',isolation_level=None)
        self.conn.execute('CREATE TABLE entries(txid TEXT PRIMARY KEY, event_hash TEXT NOT NULL)')

    def commit(self, certificate, expected_tx):
        if not self.group.verify(certificate,self.user_public,require_kind='COMMIT',require_tx=expected_tx):
            return 'DENIED_CERT'
        txid=expected_tx['txn_id']
        eh=shahex(canon(certificate['event']))
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            existing=self.conn.execute('SELECT event_hash FROM entries WHERE txid=?',(txid,)).fetchone()
            if existing:
                self.conn.execute('COMMIT')
                return 'ALREADY_COMMITTED' if existing[0]==eh else 'CONFLICT'
            self.conn.execute('INSERT INTO entries VALUES (?,?)',(txid,eh))
            self.conn.execute('COMMIT')
            return 'LOCAL_COMMITTED'
        except BaseException:
            self.conn.execute('ROLLBACK')
            raise
