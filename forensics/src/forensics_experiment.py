"""Accountability experiments with real Ed25519 certificates.

E1  For every compromised set S with |S| >= f+1 (all subsets up to size q), the
    adversary builds an execution FINAL certificate and a FENCE certificate
    whose signer sets intersect exactly in a chosen subset of S of size f+1.
    Forensics must return >= f+1 records, all inside S, all verifiable.
E2  Durability failure: f compromised keys plus one honest witness whose SQLite
    image is rolled back after its FINAL vote. Both certificates form; the
    rolled-back witness is identified together with the compromised keys.
E3  Framing attempts within the fault bound: forged or substituted signatures
    attributed to honest witnesses never yield a verified record. The strict
    extractor rejects the invalid FENCE certificate outright; the pair-level
    extractor reports only compromised witnesses that really signed both.
E4  Record tampering: every single-field mutation of a valid record is rejected.
E5  Audit integration: an auditor receiving both outcomes for one transaction
    reports EQUIVOCATION with the culprit set.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import itertools
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))
sys.path.insert(0, str(ROOT / 'ledger' / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import new_txn, signed_event, canon, shahex, b64  # noqa: E402
from xxxi_core import msg  # noqa: E402
from xxxii_core import FenceGroup, FENCE_VERSION, fence_signable  # noqa: E402
from xxxiii_ledger import from_group  # noqa: E402
from forensics import (extract_culprits, verify_culprit_record,  # noqa: E402
                       extract_equivocation_pairs, AccountableAuditor)


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


class Fixture:
    def __init__(self, f, label):
        self.user, self.bank = key(f'{label}-user'), key(f'{label}-bank')
        self.keys = [key(f'{label}-w{i}') for i in range(3 * f + 1)]
        self.g = FenceGroup(f, self.user.public_key(), self.bank.public_key(), keys=self.keys)
        self.n, self.q, self.f = self.g.policy.n, self.g.policy.q, f
        self.tx = new_txn(f'{label}-tx', 'synthetic-account', 'synthetic-payee', 5000)
        self.txid = self.tx['txn_id']
        self.g.register_transaction(self.tx)
        self.ce = signed_event('COMMIT', self.tx, self.user, bank_key=self.bank)
        self.re = signed_event('REVOKE', self.tx, self.user)

    def sig(self, i, stage, event, view=0):
        if stage == 'FENCE':
            m = fence_signable(self.g.policy_id, self.txid, event)
        else:
            m = msg(stage, self.g.policy_id, self.txid, view, shahex(canon(event)))
        return {'id': i, 'signature': b64(self.keys[i].sign(m))}

    def honest_or_byz(self, i, stage, event, byz, pqc=None):
        if i in byz:
            return self.sig(i, stage, event)
        node = self.g.nodes[i]
        if stage == 'PREPARE':
            s = node.prepare(event, self.txid, 0)
        elif stage == 'FINAL':
            s = node.final(event, self.txid, pqc)
        else:
            s = node.fence(event, self.txid)
        return {'id': i, 'signature': s} if s else None

    def attack(self, byz, inter, rng):
        """Execution path: inter + f honest A; withdrawal path: inter + f honest B."""
        others = [i for i in range(self.n) if i not in inter]
        rng.shuffle(others)
        need = self.q - len(inter)
        exec_side, wd_side = others[:need], others[need:2 * need]
        prep = [self.honest_or_byz(i, 'PREPARE', self.ce, byz)
                for i in list(inter) + exec_side]
        prep = [p for p in prep if p]
        pqc = self.g.prepare_qc(self.ce, 0, prep[:self.q])
        assert self.g.check_prepare_qc(pqc, self.txid)
        fin = [self.honest_or_byz(i, 'FINAL', self.ce, byz, pqc) for i in list(inter) + exec_side]
        fin = [x for x in fin if x]
        fen = [self.honest_or_byz(i, 'FENCE', self.re, byz) for i in list(inter) + wd_side]
        fen = [x for x in fen if x]
        fc = self.g.final_qc(self.ce, 0, pqc, fin[:self.q]) if len(fin) >= self.q else None
        rc = (dict(version=FENCE_VERSION, policy_id=self.g.policy_id, event=self.re, votes=fen[:self.q])
              if len(fen) >= self.q else None)
        return fc, rc

    def close(self):
        self.g.close()


def e1(f, rng):
    rows = []
    n, q = 3 * f + 1, 2 * f + 1
    for size in range(f + 1, q + 1):
        for byz in itertools.combinations(range(n), size):
            for inter in itertools.combinations(byz, f + 1):
                fx = Fixture(f, f'e1-{f}-{"".join(map(str, byz))}-{"".join(map(str, inter))}')
                try:
                    fc, rc = fx.attack(set(byz), inter, rng)
                    both = (fc is not None and rc is not None and fx.g.check_final(fc, fx.txid)
                            and fx.g.check_fence(rc, fx.txid))
                    ver = from_group(fx.g)
                    recs = extract_culprits(fc, rc, ver, fx.tx)['records'] if both else []
                    ids = sorted(r['witness'] for r in recs)
                    rows.append(dict(f=f, compromised=size, both_certificates=int(both),
                                     culprits=len(ids), culprits_subset_of_compromised=int(set(ids) <= set(byz)),
                                     culprits_equal_intersection=int(ids == sorted(inter)),
                                     honest_accused=len(set(ids) - set(byz)),
                                     records_verified=int(all(verify_culprit_record(r, ver, fx.tx)
                                                              for r in recs))))
                finally:
                    fx.close()
    return rows


def e2(f, rng):
    """f compromised keys + one honest witness rolled back after FINAL."""
    rows = []
    n, q = 3 * f + 1, 2 * f + 1
    for byz in itertools.combinations(range(n), f):
        for victim in [i for i in range(n) if i not in byz]:
            fx = Fixture(f, f'e2-{f}-{"".join(map(str, byz))}-{victim}')
            try:
                B = set(byz)
                others = [i for i in range(n) if i not in B and i != victim]
                rng.shuffle(others)
                exec_side, wd_side = others[:f], others[f:2 * f]
                members = list(byz) + [victim] + exec_side
                prep = [fx.honest_or_byz(i, 'PREPARE', fx.ce, B) for i in members]
                pqc = fx.g.prepare_qc(fx.ce, 0, [p for p in prep if p][:q])
                node = fx.g.nodes[victim]
                image_before = node.db.serialize()       # durable image before FINAL
                fin = [fx.honest_or_byz(i, 'FINAL', fx.ce, B, pqc) for i in members]
                fin = [x for x in fin if x]
                node.db.deserialize(image_before)        # storage rollback
                fen = [fx.honest_or_byz(i, 'FENCE', fx.re, B) for i in list(byz) + [victim] + wd_side]
                fen = [x for x in fen if x]
                fc = fx.g.final_qc(fx.ce, 0, pqc, fin[:q]) if len(fin) >= q else None
                rc = (dict(version=FENCE_VERSION, policy_id=fx.g.policy_id, event=fx.re, votes=fen[:q])
                      if len(fen) >= q else None)
                both = bool(fc and rc and fx.g.check_final(fc, fx.txid) and fx.g.check_fence(rc, fx.txid))
                recs = extract_culprits(fc, rc, from_group(fx.g), fx.tx)['records'] if both else []
                ids = sorted(r['witness'] for r in recs)
                rows.append(dict(f=f, compromised=f, rolled_back=1, both_certificates=int(both),
                                 culprits=len(ids), victim_identified=int(victim in ids),
                                 culprits_equal_byz_plus_victim=int(ids == sorted(list(byz) + [victim]))))
            finally:
                fx.close()
    return rows


def e3(f, rng, trials=64):
    """Framing attempts: a valid FINAL certificate with up to f compromised keys,
    and a FENCE 'certificate' padded with forged or transplanted signatures."""
    rows = []
    n, q = 3 * f + 1, 2 * f + 1
    for t in range(trials):
        fx = Fixture(f, f'e3-{f}-{t}')
        try:
            byz = set(rng.sample(range(n), f))
            order = list(range(n))
            rng.shuffle(order)
            prep = [fx.honest_or_byz(i, 'PREPARE', fx.ce, byz) for i in order]
            pqc = fx.g.prepare_qc(fx.ce, 0, [p for p in prep if p][:q])
            fin = [fx.honest_or_byz(i, 'FINAL', fx.ce, byz, pqc) for i in order]
            fin = [x for x in fin if x][:q]
            fc = fx.g.final_qc(fx.ce, 0, pqc, fin)
            assert fx.g.check_final(fc, fx.txid)
            honest_final = [r['id'] for r in fin if r['id'] not in byz]
            fake = [fx.sig(i, 'FENCE', fx.re) for i in byz]
            mode = t % 3
            for i in honest_final[:q - len(fake)]:
                if mode == 0:      # random bytes as signature
                    fake.append({'id': i, 'signature': b64(rng.randbytes(64))})
                elif mode == 1:    # transplant the witness's FINAL signature
                    fake.append({'id': i, 'signature': next(r['signature'] for r in fin if r['id'] == i)})
                else:              # a compromised key signs under the honest id
                    s = fx.sig(next(iter(byz)), 'FENCE', fx.re)
                    fake.append({'id': i, 'signature': s['signature']})
            rc = dict(version=FENCE_VERSION, policy_id=fx.g.policy_id, event=fx.re, votes=fake[:q])
            strict = extract_culprits(fc, rc, from_group(fx.g), fx.tx)
            pairs = extract_equivocation_pairs(fc, rc, fx.txid, fx.g.policy_id, fx.g.pubs)
            rows.append(dict(f=f, mode=['random', 'transplant', 'foreign_key'][mode],
                             fence_valid=int(fx.g.check_fence(rc, fx.txid)),
                             strict_status=strict['status'], records=len(strict['records']),
                             honest_accused=sum(1 for r in strict['records'] if r['witness'] not in byz),
                             pair_records=len(pairs),
                             pair_honest_accused=sum(1 for r in pairs if r['witness'] not in byz)))
        finally:
            fx.close()
    return rows


def mutations(rec):
    out = []
    for path in (('witness',), ('txid',), ('policy_id',), ('final', 'view'), ('final', 'signature'),
                 ('fence', 'signature'), ('final', 'event', 'tx', 'amount_minor'),
                 ('fence', 'event', 'tx', 'payee'), ('fence', 'event', 'kind'), ('version',)):
        r = copy.deepcopy(rec)
        cur = r
        for k in path[:-1]:
            cur = cur[k]
        v = cur[path[-1]]
        if isinstance(v, int):
            cur[path[-1]] = v + 1
        elif path[-1] == 'signature':
            raw = bytearray(__import__('base64').b64decode(v))
            raw[0] ^= 1
            cur[path[-1]] = b64(bytes(raw))
        elif path[-1] == 'kind':
            cur[path[-1]] = 'COMMIT'
        else:
            cur[path[-1]] = v + 'x'
        out.append(('.'.join(path), r))
    r = copy.deepcopy(rec)
    r['final']['signature'], r['fence']['signature'] = r['fence']['signature'], r['final']['signature']
    out.append(('swap_signatures', r))
    return out


def e4(f, rng):
    rows = []
    fx = Fixture(f, f'e4-{f}')
    try:
        byz = set(range(f + 1))
        fc, rc = fx.attack(byz, tuple(range(f + 1)), rng)
        ver = from_group(fx.g)
        recs = extract_culprits(fc, rc, ver, fx.tx)['records']
        for rec in recs:
            for name, m in mutations(rec):
                ok = verify_culprit_record(m, ver, fx.tx)
                rows.append(dict(f=f, witness=rec['witness'], mutation=name, accepted=int(ok)))
    finally:
        fx.close()
    return rows


def e5(f, rng):
    fx = Fixture(f, f'e5-{f}')
    try:
        byz = set(range(f + 1))
        fc, rc = fx.attack(byz, tuple(range(f + 1)), rng)
        ver = from_group(fx.g)
        aud = AccountableAuditor(ver, lambda t: fx.tx if t == fx.txid else None)
        a = aud.submit(fc, 'COMMIT')
        b = aud.submit(rc, 'REVOKE')
        return dict(f=f, first=a['status'], second=b['status'], culprits=b.get('culprits'))
    finally:
        fx.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'forensics' / 'results')
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261109)
    res = dict(e1=[], e2=[], e3=[], e4=[], e5=[])
    for f in (1, 2):
        res['e1'] += e1(f, rng)
        res['e2'] += e2(f, rng)
        res['e3'] += e3(f, rng)
        res['e4'] += e4(f, rng)
        res['e5'].append(e5(f, rng))
    summary = {}
    for f in (1, 2):
        r1 = [r for r in res['e1'] if r['f'] == f]
        r2 = [r for r in res['e2'] if r['f'] == f]
        r3 = [r for r in res['e3'] if r['f'] == f]
        r4 = [r for r in res['e4'] if r['f'] == f]
        summary[f'f{f}'] = dict(
            e1_attacks=len(r1), e1_both_certificates=sum(r['both_certificates'] for r in r1),
            e1_min_culprits=min(r['culprits'] for r in r1),
            e1_culprits_equal_intersection=sum(r['culprits_equal_intersection'] for r in r1),
            e1_honest_accused=sum(r['honest_accused'] for r in r1),
            e1_records_verified=sum(r['records_verified'] for r in r1),
            e2_cases=len(r2), e2_both_certificates=sum(r['both_certificates'] for r in r2),
            e2_victim_identified=sum(r['victim_identified'] for r in r2),
            e2_exact=sum(r['culprits_equal_byz_plus_victim'] for r in r2),
            e3_framing_attempts=len(r3), e3_fence_valid=sum(r['fence_valid'] for r in r3),
            e3_records=sum(r['records'] for r in r3), e3_honest_accused=sum(r['honest_accused'] for r in r3),
            e3_strict_no_valid_conflict=sum(r['strict_status'] == 'NO_VALID_CONFLICT' for r in r3),
            e3_pair_records=sum(r['pair_records'] for r in r3),
            e3_pair_honest_accused=sum(r['pair_honest_accused'] for r in r3),
            e4_mutations=len(r4), e4_accepted=sum(r['accepted'] for r in r4),
            e5=[r for r in res['e5'] if r['f'] == f][0])
    (a.out / 'FORENSICS_RESULTS.json').write_text(json.dumps(res, indent=1) + '\n', encoding='utf-8')
    (a.out / 'FORENSICS_SUMMARY.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
