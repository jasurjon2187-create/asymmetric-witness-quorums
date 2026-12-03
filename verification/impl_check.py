"""Implementation-level exhaustive state exploration of the real witness code.

Unlike model_check.py, every transition here calls the artifact's own
FenceWitness methods (Ed25519 signatures, SQLite transactions) and every
certificate is assembled from real signatures and checked with the artifact's
verifiers (check_prepare_qc, check_final, check_fence).

Scope (bounded): one registered transaction, view 0, no storage rollback.
Every honest witness is offered PREPARE and FINAL for the execution event (C),
PREPARE for the payer-signed withdrawal event (R) -- which variant A must refuse
at the witness -- and FENCE. Byzantine witnesses sign every statement. Honest
witnesses are interchangeable, so a state is the multiset of honest local
states; each canonical state keeps one concrete representative (serialized
SQLite images), which is restored before each transition.

Outputs
  * exclusion result for every Byzantine count b in 0..f+1, with transferable
    culprit evidence for every violating state (forensics module);
  * bounded transition agreement with the abstract model (model_check.Model,
    variant A, max_view = 0): for every reachable canonical state, every honest
    local-state class and every offered action, the implementation's successor
    state and observable output (signature released or refusal) equal those of
    the model, whose replies to repeated identical requests return the stored
    vote; certificate availability (PREPARE, FINAL and FENCE certificates,
    assembled from real signatures and checked by the artifact's verifiers)
    equals the model's ghost certificates in every state; and the reachable
    state sets coincide.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))
sys.path.insert(0, str(ROOT / 'forensics' / 'src'))
sys.path.insert(1, str(ROOT / 'ledger' / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import new_txn, signed_event, canon, shahex, b64  # noqa: E402
from xxxi_core import msg  # noqa: E402
from xxxii_core import FenceGroup, FENCE_VERSION, fence_signable  # noqa: E402
import model_check as mc  # noqa: E402
from forensics import extract_culprits, verify_culprit_record  # noqa: E402
from xxxiii_ledger import from_group  # noqa: E402


def det_key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


class ImplExplorer:
    def __init__(self, f, b):
        self.f, self.b = f, b
        self.user = det_key('impl-user')
        self.bank = det_key('impl-bank')
        n = 3 * f + 1
        self.keys = [det_key(f'impl-witness-{i}') for i in range(n)]
        self.g = FenceGroup(f, self.user.public_key(), self.bank.public_key(), keys=self.keys)
        self.n, self.q = self.g.policy.n, self.g.policy.q
        self.tx = new_txn(f'IMPL-{f}-{b}', 'synthetic-account', 'synthetic-payee', 1000)
        self.txid = self.tx['txn_id']
        self.g.register_transaction(self.tx)
        self.ev = {'C': signed_event('COMMIT', self.tx, self.user, bank_key=self.bank),
                   'R': signed_event('REVOKE', self.tx, self.user)}
        self.dig = {k: shahex(canon(v)) for k, v in self.ev.items()}
        self.val_of = {v: k for k, v in self.dig.items()}
        self.honest = list(range(self.n - b))
        self.byz = list(range(self.n - b, self.n))

    # -------------------------------------------------------------- snapshots
    def snapshot(self):
        return tuple(self.g.nodes[i].db.serialize() for i in self.honest)

    def restore(self, snap):
        for i, data in zip(self.honest, snap):
            self.g.nodes[i].db.deserialize(data)

    def local(self, i):
        db = self.g.nodes[i].db
        p0 = f0 = mc.NONE
        for stage, digest in db.execute(
                'SELECT stage,digest FROM votes WHERE txid=? AND view=0', (self.txid,)):
            if stage == 'PREPARE':
                p0 = self.val_of[digest]
            elif stage == 'FINAL':
                f0 = self.val_of[digest]
        fence = 1 if db.execute('SELECT 1 FROM fences WHERE txid=?', (self.txid,)).fetchone() else 0
        return (p0, f0, mc.NONE, mc.NONE, mc.NONE, fence)

    def canonical(self):
        return tuple(sorted(self.local(i) for i in self.honest))

    # ----------------------------------------------------------- certificates
    def votes(self, stage, val):
        out = []
        for i in self.honest:
            if stage == 'FENCE':
                row = self.g.nodes[i].db.execute(
                    'SELECT signature FROM fences WHERE txid=? AND event_hash=?',
                    (self.txid, self.dig[val])).fetchone()
            else:
                row = self.g.nodes[i].db.execute(
                    'SELECT signature FROM votes WHERE txid=? AND view=0 AND stage=? AND digest=?',
                    (self.txid, stage, self.dig[val])).fetchone()
            if row:
                out.append({'id': i, 'signature': row[0]})
        for i in self.byz:
            if stage == 'FENCE':
                m = fence_signable(self.g.policy_id, self.txid, self.ev[val])
            else:
                m = msg(stage, self.g.policy_id, self.txid, 0, self.dig[val])
            out.append({'id': i, 'signature': b64(self.keys[i].sign(m))})
        return out

    def pqc(self, val):
        v = self.votes('PREPARE', val)
        if len(v) < self.q:
            return None
        # Prefer Byzantine signatures: worst case for the intersection.
        v = sorted(v, key=lambda r: r['id'] not in self.byz)[:self.q]
        qc = self.g.prepare_qc(self.ev[val], 0, v)
        assert self.g.check_prepare_qc(qc, self.txid)
        return qc

    def certificates(self):
        out = {}
        for val in ('C', 'R'):
            pq = self.pqc(val)
            out['PQC_' + val] = pq
            fv = self.votes('FINAL', val)
            if pq is not None and len(fv) >= self.q:
                fv = sorted(fv, key=lambda r: r['id'] not in self.byz)[:self.q]
                fc = self.g.final_qc(self.ev[val], 0, pq, fv)
                assert self.g.check_final(fc, self.txid)
                out['FQC_' + val] = fc
            else:
                out['FQC_' + val] = None
        fv = self.votes('FENCE', 'R')
        if len(fv) >= self.q:
            fv = sorted(fv, key=lambda r: r['id'] not in self.byz)[:self.q]
            fc = dict(version=FENCE_VERSION, policy_id=self.g.policy_id, event=self.ev['R'], votes=fv)
            assert self.g.check_fence(fc, self.txid)
            out['FENCE'] = fc
        else:
            out['FENCE'] = None
        return out

    # ---------------------------------------------------------------- actions
    def actions(self, i, certs):
        node = self.g.nodes[i]
        yield 'PREPARE0C', lambda: node.prepare(self.ev['C'], self.txid, 0)
        yield 'PREPARE0R', lambda: node.prepare(self.ev['R'], self.txid, 0)
        if certs['PQC_C'] is not None:
            yield 'FINAL0C', lambda: node.final(self.ev['C'], self.txid, certs['PQC_C'])
        yield 'FENCE', lambda: node.fence(self.ev['R'], self.txid)

    def explore(self):
        start = self.canonical()
        seen = {start: self.snapshot()}
        dq = deque([start])
        edges = {}
        certs_at = {}
        calls = 0
        violations = []
        while dq:
            key = dq.popleft()
            snap = seen[key]
            self.restore(snap)
            certs = self.certificates()
            certs_at[key] = (certs['PQC_C'] is not None, certs['FQC_C'] is not None, certs['FENCE'] is not None,
                             certs['PQC_R'] is not None or certs['FQC_R'] is not None)
            if certs['FQC_C'] is not None and certs['FENCE'] is not None:
                ver = from_group(self.g)
                res = extract_culprits(certs['FQC_C'], certs['FENCE'], ver, self.tx)
                rec = res['records']
                violations.append(dict(state=[list(s) for s in key],
                                       culprits=[r['witness'] for r in rec],
                                       culprits_within_byzantine=all(r['witness'] in self.byz for r in rec),
                                       evidence_verified=(res['status'] == 'CONFLICT' and
                                                          all(verify_culprit_record(r, ver, self.tx) for r in rec))))
            done_locals = set()
            for i in self.honest:
                li = self.local(i)
                if li in done_locals:
                    continue
                done_locals.add(li)
                for label, act in list(self.actions(i, certs)):
                    self.restore(snap)
                    out = act()
                    calls += 1
                    nk = self.canonical()
                    edges[(key, li, label)] = (nk, out is not None)
                    if nk not in seen:
                        seen[nk] = self.snapshot()
                        dq.append(nk)
        self.restore(seen[start])
        return seen, edges, certs_at, calls, violations

    def close(self):
        self.g.close()


def model_state(key, m):
    H = tuple(sorted((d, tuple(sorted(mc.released(d))), 0) for d in key))
    return (H, m.recompute_ghosts(H, (frozenset(), frozenset(), False)))


def model_response(m, key, li, label):
    """The abstract model's answer to one request: (successor key, signature?)."""
    state = model_state(key, m)
    H, ghosts = state
    moves = dict(m.local_moves(li, H, ghosts))
    if label in moves:
        succ = list(key)
        succ[succ.index(li)] = moves[label]
        return tuple(sorted(succ)), True
    p0, f0, _, _, _, fence = li
    replay = ((label == 'PREPARE0C' and p0 == 'C' and not fence) or
              (label == 'FINAL0C' and f0 == 'C') or (label == 'FENCE' and fence == 1))
    return key, replay


def run(f, b):
    t0 = time.perf_counter()
    ex = ImplExplorer(f, b)
    try:
        seen, edges, certs_at, calls, violations = ex.explore()
    finally:
        ex.close()
    m = mc.Model(f, b, 'A', ('C',), 0)
    states, _, _ = mc.explore(m)
    abst = {tuple(sorted(w[0] for w in st[0])) for st in states}
    impl = set(seen)
    edge_mism = sum(1 for (key, li, label), got in edges.items() if model_response(m, key, li, label) != got)
    cert_mism = 0
    for key, (pqc_c, fqc_c, fence, any_r) in certs_at.items():
        g = model_state(key, m)[1]
        if (pqc_c, fqc_c, fence, any_r) != ((0, 'C') in g[0], (0, 'C') in g[1], g[2], False):
            cert_mism += 1
    refused_r = sum(1 for (key, li, label), (nk, out) in edges.items() if label == 'PREPARE0R' and not out and nk == key)
    total_r = sum(1 for (key, li, label) in edges if label == 'PREPARE0R')
    return dict(f=f, n=3 * f + 1, q=2 * f + 1, byzantine=b, canonical_states=len(impl),
                labelled_transitions=len(edges), witness_calls=calls,
                transition_mismatches=edge_mism, certificate_mismatches=cert_mism,
                withdrawal_prepare_refused=f'{refused_r}/{total_r}',
                exclusion_violations=len(violations),
                violations_all_culprits_byzantine=all(v['culprits_within_byzantine'] for v in violations),
                violations_all_evidence_verified=all(v['evidence_verified'] for v in violations),
                min_culprits=min((len(v['culprits']) for v in violations), default=None),
                abstract_states=len(abst), impl_minus_abstract=len(impl - abst),
                abstract_minus_impl=len(abst - impl),
                seconds=round(time.perf_counter() - t0, 2))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=Path(__file__).resolve().parent / 'results')
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for f in (1, 2):
        for b in range(0, f + 2):
            r = run(f, b)
            print(json.dumps(r), flush=True)
            rows.append(r)
    (a.out / 'IMPL_CHECK.json').write_text(json.dumps(rows, indent=1) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
