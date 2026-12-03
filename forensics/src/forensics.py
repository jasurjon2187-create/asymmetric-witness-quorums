"""Accountable certificate exclusion: transferable protocol-violation evidence.

If a valid execution FINAL certificate and a valid FENCE certificate exist for
the same registered transaction and witness policy, their signer sets intersect
in at least 2q - n = f + 1 witnesses. Every witness in the intersection signed
both a FINAL statement for an execution event and a FENCE statement for a
withdrawal of the same transaction. The honest rules forbid that combination
(each check runs in the same SQLite write transaction as the opposite vote), so
each such record is evidence that the witness's key was used outside the
protocol or that the witness lost durable state. It is evidence of a protocol
violation, not proof of intent.

Two verification levels are provided and must not be confused:

* Witness equivocation pair (``extract_equivocation_pairs``,
  ``verify_equivocation_pair``): checks only that one witness key signed a
  FINAL statement and a FENCE statement for events that name the same
  transaction. Principal (payer and bank) signatures and the registered body
  are NOT checked.
* Strict conflicting-certificate evidence (``extract_culprits``,
  ``verify_culprit_record``): requires a certificate verifier bound to the
  policy and to the pinned payer, bank and witness keys, and the registered
  transaction body. Both certificates must verify in full, both events must
  carry valid principal signatures over the registered body, and every record
  is re-verified under the same conditions.

The module never needs witness databases or signing keys.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature

from xxx_core import canon, shahex, unb64, verify_event
from xxxi_core import msg, VERSION as XXXI_VERSION
from xxxii_core import FENCE_PREFIX, FENCE_VERSION

RECORD_VERSION = 'FORENSICS.2'


def fence_message(policy_id, txid, event_digest):
    """Byte string signed by a FENCE vote (identical to xxxii_core.fence_signable)."""
    return FENCE_PREFIX + canon(dict(policy_id=policy_id, txn_id=txid, event_sha256=event_digest))


def _signers(votes):
    return {row['id']: row['signature'] for row in votes}


def _event_names(event, txid, kind):
    try:
        return isinstance(event, dict) and event.get('kind') == kind and event['tx']['txn_id'] == txid
    except (KeyError, TypeError):
        return False


# --------------------------------------------------------------------------- pair level
def extract_equivocation_pairs(final_cert, fence_cert, txid, policy_id, witness_pubs):
    """Witness-signature pairs only. No principal or registration check."""
    try:
        if final_cert['version'] != XXXI_VERSION or fence_cert['version'] != FENCE_VERSION:
            return []
        if final_cert['policy_id'] != policy_id or fence_cert['policy_id'] != policy_id:
            return []
        exec_event, wd_event = final_cert['event'], fence_cert['event']
        if not (_event_names(exec_event, txid, 'COMMIT') and _event_names(wd_event, txid, 'REVOKE')):
            return []
        view = final_cert['view']
        if type(view) is not int or view < 0:
            return []
        fin, fen = _signers(final_cert['votes']), _signers(fence_cert['votes'])
    except (KeyError, TypeError, AttributeError):
        return []
    out = []
    for wid in sorted(set(fin) & set(fen), key=lambda x: (type(x).__name__, x)):
        rec = dict(version=RECORD_VERSION, policy_id=policy_id, txid=txid, witness=wid,
                   final=dict(view=view, event=exec_event, signature=fin[wid]),
                   fence=dict(event=wd_event, signature=fen[wid]))
        if verify_equivocation_pair(rec, policy_id, witness_pubs):
            out.append(rec)
    return out


def verify_equivocation_pair(rec, policy_id, witness_pubs):
    """True iff the named witness key signed both statements of the record."""
    try:
        if set(rec) != {'version', 'policy_id', 'txid', 'witness', 'final', 'fence'}:
            return False
        if rec['version'] != RECORD_VERSION or rec['policy_id'] != policy_id:
            return False
        txid, wid = rec['txid'], rec['witness']
        if type(wid) is not int or wid not in witness_pubs:
            return False
        fin, fen = rec['final'], rec['fence']
        if set(fin) != {'view', 'event', 'signature'} or set(fen) != {'event', 'signature'}:
            return False
        if type(fin['view']) is not int or fin['view'] < 0:
            return False
        if not (_event_names(fin['event'], txid, 'COMMIT') and _event_names(fen['event'], txid, 'REVOKE')):
            return False
        pub = witness_pubs[wid]
        pub.verify(unb64(fin['signature']),
                   msg('FINAL', policy_id, txid, fin['view'], shahex(canon(fin['event']))))
        pub.verify(unb64(fen['signature']),
                   fence_message(policy_id, txid, shahex(canon(fen['event']))))
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError, AttributeError):
        return False


# --------------------------------------------------------------------------- strict level
def verify_culprit_record(rec, verifier, registered_tx):
    """Strict check: witness signatures, policy binding, principal signatures of
    both events under the verifier's pinned keys, and equality of both event
    bodies with the registered transaction."""
    try:
        if not verify_equivocation_pair(rec, verifier.policy_id, verifier.witness_pubs):
            return False
        if rec['txid'] != registered_tx['txn_id']:
            return False
        for ev in (rec['final']['event'], rec['fence']['event']):
            if ev['tx'] != registered_tx:
                return False
            if not verify_event(ev, verifier.user_pub, verifier.bank_pub):
                return False
        return True
    except (KeyError, TypeError, AttributeError):
        return False


def _execution_status(verifier, final_cert, tx, view_cert):
    if hasattr(verifier, 'verify_execution'):
        return verifier.verify_execution(final_cert, tx, view_cert)
    # verifiers without higher-view support: view 0 only, never conflated
    try:
        if final_cert['view'] != 0:
            return 'UNSUPPORTED_VIEW'
    except (KeyError, TypeError):
        return 'INVALID'
    return 'VALID' if verifier.verify(final_cert, 'COMMIT', tx) and view_cert is None else 'INVALID'


def extract_culprits(final_cert, fence_cert, verifier, registered_tx, view_cert=None):
    """Strict extraction. Returns dict(status, records).

    status is 'CONFLICT' only when both certificates verify in full against the
    verifier (policy, quorum, distinct signers, principal signatures, and for an
    execution certificate of view > 0 the VIEW certificate of that view) for the
    registered transaction. When both are otherwise valid but a view > 0
    execution certificate comes without its VIEW certificate, status is
    'INCOMPLETE_EVIDENCE' (or 'UNSUPPORTED_VIEW' for a view-0-only verifier):
    neither is reported as 'NO_VALID_CONFLICT', which means that at least one
    certificate is invalid. Records are returned only for 'CONFLICT'.
    ``verifier`` is e.g. xxxiii_ledger.CertificateVerifier.
    """
    try:
        fence_ok = verifier.verify(fence_cert, 'REVOKE', registered_tx)
        exec_status = _execution_status(verifier, final_cert, registered_tx, view_cert)
    except (KeyError, TypeError, AttributeError):
        fence_ok, exec_status = False, 'INVALID'
    if fence_ok and exec_status == 'MISSING_VIEW_EVIDENCE':
        return dict(status='INCOMPLETE_EVIDENCE', records=[],
                    reason='execution certificate of view > 0 requires its VIEW certificate')
    if fence_ok and exec_status == 'UNSUPPORTED_VIEW':
        return dict(status='UNSUPPORTED_VIEW', records=[])
    if not (fence_ok and exec_status == 'VALID'):
        return dict(status='NO_VALID_CONFLICT', records=[])
    pairs = extract_equivocation_pairs(final_cert, fence_cert, registered_tx['txn_id'],
                                       verifier.policy_id, verifier.witness_pubs)
    recs = [r for r in pairs if verify_culprit_record(r, verifier, registered_tx)]
    return dict(status='CONFLICT', records=recs)


def culprits_same_view_finals(cert_a, cert_b, txid, policy_id, witness_pubs):
    """Two FINAL certificates for different events in the same view (pair level).

    An honest witness stores at most one FINAL vote per (transaction, view), so a
    witness that signed both is faulty. Returns (witness, sig_a, sig_b) tuples.
    """
    try:
        if cert_a['view'] != cert_b['view'] or cert_a['policy_id'] != policy_id \
                or cert_b['policy_id'] != policy_id:
            return []
        da, db = shahex(canon(cert_a['event'])), shahex(canon(cert_b['event']))
        if da == db:
            return []
        view = cert_a['view']
        sa, sb = _signers(cert_a['votes']), _signers(cert_b['votes'])
    except (KeyError, TypeError, AttributeError):
        return []
    out = []
    for wid in sorted(set(sa) & set(sb)):
        try:
            pub = witness_pubs[wid]
            pub.verify(unb64(sa[wid]), msg('FINAL', policy_id, txid, view, da))
            pub.verify(unb64(sb[wid]), msg('FINAL', policy_id, txid, view, db))
            out.append((wid, sa[wid], sb[wid]))
        except (InvalidSignature, KeyError, TypeError, ValueError):
            continue
    return out


class AccountableAuditor:
    """Audit-side conflict handler (strict level).

    ``verifier`` must be bound to the witness policy and to the pinned payer,
    bank and witness keys; ``registered`` maps a transaction identifier to the
    registered transaction body, as recorded by the ledger's registration step.
    The auditor keeps the first fully verified terminal certificate per
    transaction. When a fully verified certificate for the opposite outcome
    arrives, it returns the strict culprit records.
    """
    def __init__(self, verifier, registered):
        self.verifier = verifier
        self.registered = registered
        self.first = {}

    def submit(self, cert, kind, view_cert=None):
        """kind 'COMMIT' (execution FINAL certificate of any view, with the VIEW
        certificate when its view is > 0) or 'REVOKE' (FENCE certificate)."""
        try:
            txid = cert['event']['tx']['txn_id']
        except (KeyError, TypeError):
            return dict(status='INVALID')
        tx = self.registered(txid)
        if tx is None:
            return dict(status='INVALID')
        if kind == 'COMMIT':
            st = _execution_status(self.verifier, cert, tx, view_cert)
            if st in ('MISSING_VIEW_EVIDENCE', 'UNSUPPORTED_VIEW'):
                return dict(status='INCOMPLETE_EVIDENCE' if st == 'MISSING_VIEW_EVIDENCE' else st)
            if st != 'VALID':
                return dict(status='INVALID')
        elif not self.verifier.verify(cert, kind, tx):
            return dict(status='INVALID')
        prior = self.first.get(txid)
        if prior is None:
            self.first[txid] = (kind, cert, view_cert)
            return dict(status='RECORDED')
        pkind, pcert, pvc = prior
        if pkind == kind:
            return dict(status='CONSISTENT')
        if pkind == 'COMMIT':
            final_cert, fence_cert, vc = pcert, cert, pvc
        else:
            final_cert, fence_cert, vc = cert, pcert, view_cert
        res = extract_culprits(final_cert, fence_cert, self.verifier, tx, vc)
        return dict(status='EQUIVOCATION', culprits=[r['witness'] for r in res['records']],
                    records=res['records'])
