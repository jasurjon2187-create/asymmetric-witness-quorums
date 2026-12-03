"""Implementation-level exploration of the real witness code under storage rollback.

Extends impl_check.py (view 0) to the rollback fault of the abstract model:
the adversary may restore the SQLite database of at most r distinct honest
witnesses to its initial image, each any number of times. Signatures a witness
released before a rollback stay in the collector's hands: every concrete state
records, per honest witness, the signatures it actually returned (real Ed25519
outputs of FenceWitness), and every certificate is assembled from those
released signatures plus Byzantine signatures and checked by the artifact's
verifiers.

A canonical state is the multiset of honest records (local state, released
statements, rolled-back flag), exactly the abstract model's witness record.
Each canonical state keeps one concrete representative. Database images are
cached per (witness, local state); whenever real code reaches a local state
that is already cached, the explorer compares the normalised database contents
(votes, fences, current view and locked event) with the cached image and counts
any divergence.

For every reachable canonical state, every honest record class and every
offered request (PREPARE and FINAL for execution, PREPARE for the withdrawal,
FENCE, and ROLLBACK when the budget allows it), the implementation's successor
state and observable output are compared with model_check.Model (variant A,
view 0, same rollback budget); certificate availability and the reachable
state sets are compared as well. When both terminal certificates exist, the
strict extraction of the forensics module must name at least f+1 witnesses,
each of which is Byzantine or has been rolled back, and every record must
verify.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import model_check as mc  # noqa: E402
from impl_check import ImplExplorer  # noqa: E402
from xxxi_core import msg  # noqa: E402
from xxx_core import b64, canon, shahex  # noqa: E402
from xxxii_core import FENCE_VERSION, fence_signable  # noqa: E402
from forensics import extract_culprits, verify_culprit_record  # noqa: E402
from xxxiii_ledger import from_group  # noqa: E402

STMT = {'PREPARE0C': ('P', 0, 'C'), 'FINAL0C': ('F', 0, 'C'), 'FENCE': ('X',)}


class RollbackExplorer(ImplExplorer):
    def __init__(self, f, b, r):
        super().__init__(f, b)
        self.r = r
        self.init_img = {i: self.g.nodes[i].db.serialize() for i in self.honest}
        self.img = {}
        self.norm = {}
        self.divergences = 0

    # ------------------------------------------------------------ db images
    def normalised(self, i):
        db = self.g.nodes[i].db
        votes = tuple(db.execute('SELECT txid,view,stage,digest,signature FROM votes ORDER BY view,stage'))
        fences = tuple(db.execute('SELECT txid,event_hash,signature FROM fences'))
        st = db.execute('SELECT view,lock_json FROM state WHERE txid=?', (self.txid,)).fetchone()
        lock_ev = None
        if st and st[1]:
            lock_ev = shahex(canon(json.loads(st[1])['event']))
        return votes, fences, (st[0] if st else 0), lock_ev

    def remember(self, i, local):
        key = (i, local)
        if key not in self.img:
            self.img[key] = self.g.nodes[i].db.serialize()
            self.norm[key] = self.normalised(i)
        elif self.normalised(i) != self.norm[key]:
            self.divergences += 1

    def load(self, rep):
        for i, (local, _, _) in zip(self.honest, rep):
            self.g.nodes[i].db.deserialize(self.img[(i, local)])

    @staticmethod
    def canon_key(rep):
        return tuple(sorted((local, tuple(sorted(rel)), rb) for local, rel, rb in rep))

    # ---------------------------------------------------------- certificates
    def released_votes(self, rep, stmt, signable):
        out = [{'id': i, 'signature': rel[stmt]} for i, (_, rel, _) in zip(self.honest, rep) if stmt in rel]
        out += [{'id': i, 'signature': b64(self.keys[i].sign(signable))} for i in self.byz]
        return sorted(out, key=lambda v: v['id'] not in self.byz)[:self.q] if len(out) >= self.q else None

    def certs(self, rep):
        g, q = self.g, self.q
        out = {'PQC_C': None, 'FQC_C': None, 'FENCE': None}
        pv = self.released_votes(rep, ('P', 0, 'C'), msg('PREPARE', g.policy_id, self.txid, 0, self.dig['C']))
        if pv is not None:
            pq = g.prepare_qc(self.ev['C'], 0, pv)
            assert g.check_prepare_qc(pq, self.txid)
            out['PQC_C'] = pq
            fv = self.released_votes(rep, ('F', 0, 'C'), msg('FINAL', g.policy_id, self.txid, 0, self.dig['C']))
            if fv is not None:
                fc = g.final_qc(self.ev['C'], 0, pq, fv)
                assert g.check_final(fc, self.txid)
                out['FQC_C'] = fc
        xv = self.released_votes(rep, ('X',), fence_signable(g.policy_id, self.txid, self.ev['R']))
        if xv is not None:
            fc = dict(version=FENCE_VERSION, policy_id=g.policy_id, event=self.ev['R'], votes=xv)
            assert g.check_fence(fc, self.txid)
            out['FENCE'] = fc
        return out

    # -------------------------------------------------------------- explore
    def explore_rb(self):
        start = tuple((self.local(i), {}, 0) for i in self.honest)
        for i in self.honest:
            self.remember(i, self.local(i))
        k0 = self.canon_key(start)
        seen = {k0: start}
        dq = deque([k0])
        edges, certs_at, violations = {}, {}, []
        calls = 0
        while dq:
            key = dq.popleft()
            rep = seen[key]
            c = self.certs(rep)
            certs_at[key] = (c['PQC_C'] is not None, c['FQC_C'] is not None, c['FENCE'] is not None)
            if c['FQC_C'] is not None and c['FENCE'] is not None:
                ver = from_group(self.g)
                res = extract_culprits(c['FQC_C'], c['FENCE'], ver, self.tx)
                named = [rec['witness'] for rec in res['records']]
                faulty = set(self.byz) | {i for i, (_, _, rb) in zip(self.honest, rep) if rb}
                violations.append(dict(
                    named=named,
                    named_faulty=all(w in faulty for w in named),
                    verified=res['status'] == 'CONFLICT' and all(
                        verify_culprit_record(rec, ver, self.tx) for rec in res['records'])))
            rolled = sum(rb for _, _, rb in rep)
            done = set()
            for idx, i in enumerate(self.honest):
                local, rel, rb = rep[idx]
                cls = (local, tuple(sorted(rel)), rb)
                if cls in done:
                    continue
                done.add(cls)
                node = self.g.nodes[i]
                acts = [('PREPARE0C', lambda: node.prepare(self.ev['C'], self.txid, 0)),
                        ('PREPARE0R', lambda: node.prepare(self.ev['R'], self.txid, 0))]
                if c['PQC_C'] is not None:
                    acts.append(('FINAL0C', lambda: node.final(self.ev['C'], self.txid, c['PQC_C'])))
                acts.append(('FENCE', lambda: node.fence(self.ev['R'], self.txid)))
                if local != mc.INIT and (rb or rolled < self.r):
                    acts.append(('ROLLBACK', lambda: node.db.deserialize(self.init_img[i])))
                for label, act in acts:
                    self.load(rep)
                    out = act()
                    calls += 1
                    nl = self.local(i)
                    self.remember(i, nl)
                    nrel = dict(rel)
                    signed = label != 'ROLLBACK' and out is not None
                    if signed:
                        stmt = STMT.get(label)
                        if stmt is None or nrel.get(stmt, out) != out:
                            raise AssertionError(f'unexpected signature for {label}')
                        nrel[stmt] = out
                    nrb = 1 if label == 'ROLLBACK' else rb
                    nrep = list(rep)
                    nrep[idx] = (nl, nrel, nrb)
                    nrep = tuple(nrep)
                    nk = self.canon_key(nrep)
                    edges[(key, cls, label)] = (nk, signed)
                    if nk not in seen:
                        seen[nk] = nrep
                        dq.append(nk)
        return seen, edges, certs_at, calls, violations


def model_answer(m, succ_map, key, cls, label):
    moves = succ_map[key]
    if label == 'ROLLBACK':
        lab = f'ROLLBACK{cls[0]}'
        return (moves[(cls, lab)], False) if (cls, lab) in moves else (key, False)
    if (cls, label) in moves:
        return moves[(cls, label)], True
    p0, f0, _, _, _, fence = cls[0]
    replay = ((label == 'PREPARE0C' and p0 == 'C' and not fence) or
              (label == 'FINAL0C' and f0 == 'C') or (label == 'FENCE' and fence == 1))
    return key, replay


def run(f, b, r, model_cls=mc.Model):
    t0 = time.perf_counter()
    ex = RollbackExplorer(f, b, r)
    try:
        seen, edges, certs_at, calls, violations = ex.explore_rb()
        divergences = ex.divergences
    finally:
        ex.close()
    m = model_cls(f, b, 'A', ('C',), 0, rollback=r)
    states, _, _ = mc.explore(m)
    ghosts = {st[0]: st[1] for st in states}
    succ_map = {}
    for st in states:
        succ_map[st[0]] = {(w, label): t[0] for w, label, t in m.record_successors(st)}
    abst = set(ghosts)
    impl = set(seen)
    edge_mism = 0
    for (key, cls, label), got in edges.items():
        if key not in succ_map or model_answer(m, succ_map, key, cls, label) != got:
            edge_mism += 1
    cert_mism = 0
    for key, got in certs_at.items():
        g = ghosts.get(key)
        if g is None or got != ((0, 'C') in g[0], (0, 'C') in g[1], g[2]):
            cert_mism += 1
    rb_edges = sum(1 for (_, _, label) in edges if label == 'ROLLBACK')
    refused_r = sum(1 for (key, _, label), (nk, out) in edges.items()
                    if label == 'PREPARE0R' and not out and nk == key)
    total_r = sum(1 for (_, _, label) in edges if label == 'PREPARE0R')
    # The reviewer's schedule: an execution certificate exists while fewer than q
    # durable FINAL votes remain at honest witnesses (b = 0).
    cert_below_durable = sum(1 for key, (_, fqc, _) in certs_at.items()
                             if fqc and sum(1 for w in key if w[0][1] == 'C') + b < 2 * f + 1)
    return dict(f=f, n=3 * f + 1, q=2 * f + 1, byzantine=b, rollback_budget=r,
                canonical_states=len(impl), labelled_transitions=len(edges),
                rollback_transitions=rb_edges, witness_calls=calls,
                transition_mismatches=edge_mism, certificate_mismatches=cert_mism,
                image_divergences=divergences,
                withdrawal_prepare_refused=f'{refused_r}/{total_r}',
                exec_cert_with_fewer_than_q_durable_finals=cert_below_durable,
                exclusion_violations=len(violations),
                violations_all_named_faulty=all(v['named_faulty'] for v in violations),
                violations_all_evidence_verified=all(v['verified'] for v in violations),
                min_named=min((len(v['named']) for v in violations), default=None),
                abstract_states=len(abst), impl_minus_abstract=len(impl - abst),
                abstract_minus_impl=len(abst - impl),
                seconds=round(time.perf_counter() - t0, 2))


CONFIGS = [(1, 0, 1), (1, 1, 1), (1, 0, 2), (2, 0, 1), (2, 1, 1), (2, 2, 1), (2, 0, 2), (2, 1, 2)]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=Path(__file__).resolve().parent / 'results')
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for f, b, r in CONFIGS:
        row = run(f, b, r)
        print(json.dumps(row), flush=True)
        rows.append(row)
    (a.out / 'IMPL_CHECK_ROLLBACK.json').write_text(json.dumps(rows, indent=1) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
