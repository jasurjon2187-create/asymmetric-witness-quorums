"""Exhaustive explicit-state model checking of the witness rules (abstract model).

The model follows the honest-witness rules of the artifact implementation
(protocol/src/xxxi_core.py and xxxii_core.py) for one registered transaction:

* PREPARE: one vote per view; view 0 needs no justification; view 1 needs a
  constructible VIEW certificate whose safe value is compatible with the vote
  and with the witness's own lock.
* FINAL: needs a PREPARE certificate for the same view and value, the witness's
  own matching PREPARE vote, a compatible lock and (variant A) no FENCE for an
  execution value. FINAL sets the lock.
* NEWVIEW: a witness reports its current lock once per target view.
* FENCE (variant A only): needs a valid payer withdrawal and no durable FINAL
  vote for an execution value.

Byzantine witnesses sign every statement whenever that helps the adversary. The
collector is adversarial: every enabled action is explored in every order.
Every signed statement an honest witness releases (PREPARE, FINAL, FENCE and
VIEW reports) is recorded in an external history that durable-state rollback
cannot erase; certificates are assembled from that history plus Byzantine
signatures, and become (ghost) true as soon as q signatures for the statement
exist. Honest witnesses are interchangeable, so states are canonicalised as
multisets of (durable state, released history, rolled-back flag) records
(symmetry reduction).

Checked properties
  EXCL   no FINAL certificate for execution together with a FENCE certificate
  AGREE  no FINAL certificates for two different values (execution vs. symmetric
         REVOKE in variant V or the PREPARE interface of the implementation)
  P-FENCE     withdrawal attainable  <=>  at most f honest FINAL(C) voters
  P-FENCE-G   withdrawal guaranteed with silent Byzantine witnesses
              <=>  (n - b) - #honest FINAL(C) voters >= q
  P-STALL     (variant A, spec) no outcome attainable
              <=>  >= f+1 honest FINAL(C) voters and >= f+1 honest FENCE voters
  V-LIVE      (variant V) from every reachable view-0 state some decision is
              attainable within view 1 with silent Byzantine witnesses

Fault injection: a rollback budget r lets the adversary reset the durable state
of at most r distinct honest witnesses, each any number of times (violating the
durability assumption). Signatures released before a rollback stay usable.
"""
from __future__ import annotations

import argparse
import itertools
import json
import time
from collections import deque
from pathlib import Path

NONE = '-'
# Local state of one honest witness:
# (p0, f0, r1, p1, f1, fence)
#  p0/p1: PREPARE value in view 0/1 ('-', 'C', 'R')
#  f0/f1: FINAL value in view 0/1
#  r1   : '-' not yet reported for view 1, else reported lock value ('N', 'C', 'R')
#  fence: 0/1 durable FENCE vote (variant A)
INIT = (NONE, NONE, NONE, NONE, NONE, 0)
# A witness record is (durable, history, rolled_back):
#   durable     the tuple above (what the witness's database holds)
#   history     sorted tuple of statements the witness has ever signed and released:
#               ('P', v, val), ('F', v, val), ('X',) for FENCE, ('V1', lock) for VIEW-1 reports
#   rolled_back 1 if the witness's durable state has been reset at least once
WINIT = (INIT, (), 0)


def released(d):
    """Statements implied by a durable state (for non-rolled-back witnesses the
    history equals this set)."""
    p0, f0, r1, p1, f1, fence = d
    out = set()
    if p0 != NONE:
        out.add(('P', 0, p0))
    if f0 != NONE:
        out.add(('F', 0, f0))
    if r1 != NONE:
        out.add(('V1', r1))
    if p1 != NONE:
        out.add(('P', 1, p1))
    if f1 != NONE:
        out.add(('F', 1, f1))
    if fence:
        out.add(('X',))
    return out


def lock_of(s):
    p0, f0, r1, p1, f1, fence = s
    if f1 != NONE:
        return (1, f1)
    if f0 != NONE:
        return (0, f0)
    return None


def view_of(s):
    return 1 if s[2] != NONE else 0


class Model:
    def __init__(self, f, b, variant, values, max_view, rollback=0, byz_signs=True):
        assert variant in ('A', 'V')
        self.f, self.b, self.variant = f, b, variant
        self.bs = b if byz_signs else 0      # signatures Byzantine witnesses contribute
        self.n, self.q = 3 * f + 1, 2 * f + 1
        self.h = self.n - b
        self.values = tuple(values)
        self.max_view = max_view
        self.rollback = rollback

    # ------------------------------------------------------------------ counts
    def count(self, H, pred):
        return sum(1 for s in H if pred(s))

    def recompute_ghosts(self, H, ghosts):
        pqc, fqc, fence_cert = ghosts
        pqc, fqc = set(pqc), set(fqc)
        b, q = self.bs, self.q
        for v in range(self.max_view + 1):
            for val in self.values:
                if self.count(H, lambda w: ('P', v, val) in w[1]) + b >= q:
                    pqc.add((v, val))
                if self.count(H, lambda w: ('F', v, val) in w[1]) + b >= q:
                    fqc.add((v, val))
        if self.variant == 'A' and self.count(H, lambda w: ('X',) in w[1]) + b >= q:
            fence_cert = True
        return (frozenset(pqc), frozenset(fqc), fence_cert)

    # ------------------------------------------------------- view certificate
    def safe_values(self, H, ghosts):
        """Safe values of VIEW-1 certificates an adversarial collector can build
        from every VIEW-1 report ever released (a rolled-back witness may have
        released several) plus Byzantine reports."""
        pqc = ghosts[0]
        opts = [{st[1] for st in w[1] if st[0] == 'V1'} for w in H]
        opts = [o for o in opts if o]
        b, q = self.bs, self.q
        S = set()
        if sum(1 for o in opts if 'N' in o) + b >= q:
            S.add('N')
        for val in self.values:
            usable = sum(1 for o in opts if o & {'N', val})
            has_val = any(val in o for o in opts) or (b >= 1 and (0, val) in pqc)
            if usable + b >= q and has_val:
                S.add(val)
        return S

    # ---------------------------------------------------------------- actions
    def successors(self, state):
        return [(label, t) for _, label, t in self.record_successors(state)]

    def record_successors(self, state):
        """Successors keyed by the acting witness record: (record, label, state)."""
        H, ghosts = state
        out = []
        seen_local = set()
        flagged = sum(w[2] for w in H)
        for idx, w in enumerate(H):
            if w in seen_local:          # symmetry: identical honest witnesses
                continue
            seen_local.add(w)
            d, hist, rb = w
            for label, t in self.local_moves(d, H, ghosts):
                new_hist = tuple(sorted(set(hist) | released(t)))
                H2 = list(H)
                H2[idx] = (t, new_hist, rb)
                H2 = tuple(sorted(H2))
                out.append((w, label, (H2, self.recompute_ghosts(H2, ghosts))))
            if self.rollback and d != INIT and (rb or flagged < self.rollback):
                H2 = list(H)
                H2[idx] = self.rolled_back(w)
                H2 = tuple(sorted(H2))
                out.append((w, f'ROLLBACK{d}', (H2, self.recompute_ghosts(H2, ghosts))))
        return out

    @staticmethod
    def rolled_back(w):
        """A rollback resets the durable state; released signatures stay in the history."""
        return (INIT, w[1], 1)

    def local_moves(self, s, H, ghosts):
        p0, f0, r1, p1, f1, fence = s
        pqc = ghosts[0]
        lock = lock_of(s)
        view = view_of(s)
        A = self.variant == 'A'
        # PREPARE in view 0
        if view == 0 and p0 == NONE:
            for val in self.values:
                if A and val == 'C' and fence:
                    continue
                yield f'PREPARE0{val}', (val, f0, r1, p1, f1, fence)
        # FINAL in view 0
        if view == 0 and p0 != NONE and f0 == NONE and (0, p0) in pqc:
            if (lock is None or lock[1] == p0) and not (A and p0 == 'C' and fence):
                yield f'FINAL0{p0}', (p0, p0, r1, p1, f1, fence)
        if self.max_view >= 1:
            # NEWVIEW 1
            if r1 == NONE:
                rep = 'N' if lock is None else lock[1]
                yield 'NEWVIEW1', (p0, f0, rep, p1, f1, fence)
            # PREPARE in view 1
            if view == 1 and p1 == NONE:
                S = self.safe_values(H, ghosts)
                for val in self.values:
                    if A and val == 'C' and fence:
                        continue
                    lock_ok = lock is None or lock[1] == val
                    if val in S or ('N' in S and lock_ok):
                        yield f'PREPARE1{val}', (p0, f0, r1, val, f1, fence)
            # FINAL in view 1
            if view == 1 and p1 != NONE and f1 == NONE and (1, p1) in pqc:
                if (lock is None or lock[1] == p1) and not (A and p1 == 'C' and fence):
                    yield f'FINAL1{p1}', (p0, f0, r1, p1, p1, fence)
        # FENCE (variant A): refused after any FINAL for an execution value
        if A and not fence and f0 != 'C' and f1 != 'C':
            yield 'FENCE', (p0, f0, r1, p1, f1, 1)

    def initial(self):
        H = tuple([WINIT] * self.h)
        return (H, self.recompute_ghosts(H, (frozenset(), frozenset(), False)))

    # ------------------------------------------------------------- predicates
    @staticmethod
    def exec_cert(state):
        return any(val == 'C' for (_, val) in state[1][1])

    @staticmethod
    def revoke_final_cert(state):
        return any(val == 'R' for (_, val) in state[1][1])

    @staticmethod
    def fence_cert(state):
        return state[1][2]

    def withdraw_cert(self, state):
        return self.fence_cert(state) if self.variant == 'A' else self.revoke_final_cert(state)

    @staticmethod
    def honest_final_c(state):
        return sum(1 for w in state[0] if w[0][1] == 'C' or w[0][4] == 'C')

    @staticmethod
    def honest_fence(state):
        return sum(1 for w in state[0] if w[0][5] == 1)


def explore(model, limit=5_000_000):
    init = model.initial()
    index = {init: 0}
    states = [init]
    parent = [(-1, None)]
    succ = [[]]
    dq = deque([0])
    while dq:
        i = dq.popleft()
        for label, t in model.successors(states[i]):
            j = index.get(t)
            if j is None:
                j = len(states)
                if j >= limit:
                    raise RuntimeError('state limit exceeded')
                index[t] = j
                states.append(t)
                parent.append((i, label))
                succ.append([])
                dq.append(j)
            succ[i].append(j)
    return states, parent, succ


def backward_closure(states, succ, target):
    """Indices from which some state satisfying target is reachable."""
    pred = [[] for _ in states]
    for i, js in enumerate(succ):
        for j in js:
            pred[j].append(i)
    good = [False] * len(states)
    dq = deque()
    for i, s in enumerate(states):
        if target(s):
            good[i] = True
            dq.append(i)
    while dq:
        j = dq.popleft()
        for i in pred[j]:
            if not good[i]:
                good[i] = True
                dq.append(i)
    return good


def trace(states, parent, i):
    out = []
    while i > 0:
        p, label = parent[i]
        out.append(label)
        i = p
    return list(reversed(out))


def check(f, b, variant, values, max_view, rollback=0):
    m = Model(f, b, variant, values, max_view, rollback)
    t0 = time.perf_counter()
    states, parent, succ = explore(m)
    res = dict(f=f, n=m.n, q=m.q, byzantine=b, variant=variant,
               values=''.join(values), max_view=max_view, rollback_budget=rollback,
               states=len(states), transitions=sum(len(s) for s in succ))
    excl = [i for i, s in enumerate(states) if m.exec_cert(s) and m.fence_cert(s)]
    agree = [i for i, s in enumerate(states) if m.exec_cert(s) and m.revoke_final_cert(s)]
    res['excl_violations'] = len(excl)
    res['agree_violations'] = len(agree)
    if excl:
        k = min(excl, key=lambda i: len(trace(states, parent, i)))
        res['excl_counterexample'] = trace(states, parent, k)
    if agree:
        k = min(agree, key=lambda i: len(trace(states, parent, i)))
        res['agree_counterexample'] = trace(states, parent, k)
    if rollback == 0:
        can_exec = backward_closure(states, succ, m.exec_cert)
        can_wd = backward_closure(states, succ, m.withdraw_cert)
        res['states_with_exec_cert'] = sum(1 for s in states if m.exec_cert(s))
        res['states_with_withdraw_cert'] = sum(1 for s in states if m.withdraw_cert(s))
        stalls = [i for i in range(len(states)) if not can_exec[i] and not can_wd[i]]
        res['stall_states'] = len(stalls)
        if stalls:
            k = min(stalls, key=lambda i: len(trace(states, parent, i)))
            res['stall_witness_trace'] = trace(states, parent, k)
        view0 = [i for i, s in enumerate(states) if all(w[0][2] == NONE for w in s[0])]
        res['view0_states'] = len(view0)
        res['view0_stall_states'] = sum(1 for i in view0 if not can_exec[i] and not can_wd[i])
        if variant == 'V' and max_view >= 1:
            # V-LIVE-G: Byzantine witnesses fall silent in a view-0 state; a
            # decision must remain attainable within view 1 by honest witnesses.
            silent = Model(f, b, variant, values, max_view, byz_signs=False)
            bad = 0
            for i in view0:
                sub, _ = explore_from(silent, states[i])
                if not any(m.exec_cert(t) or m.revoke_final_cert(t) for t in sub):
                    bad += 1
            res['v_live_silent_byzantine_failures'] = bad
        if variant == 'A':
            # P-FENCE: attainability of withdrawal (Byzantine cooperative)
            mism = [i for i, s in enumerate(states)
                    if can_wd[i] != (m.fence_cert(s) or m.honest_final_c(s) <= f)]
            res['p_fence_mismatches'] = len(mism)
            if 'R' not in values:
                stall_rule = [i for i, s in enumerate(states)
                              if (not can_exec[i] and not can_wd[i]) !=
                              (m.honest_final_c(s) >= f + 1 and m.honest_fence(s) >= f + 1)]
                res['p_stall_mismatches'] = len(stall_rule)
                exec_rule = [i for i, s in enumerate(states)
                             if can_exec[i] != (m.exec_cert(s) or m.honest_fence(s) <= f)]
                res['p_exec_mismatches'] = len(exec_rule)
            # Withdrawal closed before any execution certificate exists
            res['lockout_before_exec_cert'] = sum(
                1 for i, s in enumerate(states) if not can_wd[i] and not m.exec_cert(s))
    return m, states, succ, res


def explore_from(model, start, limit=2_000_000):
    index = {start: 0}
    states = [start]
    succ = [[]]
    dq = deque([0])
    while dq:
        i = dq.popleft()
        for _, t in model.successors(states[i]):
            j = index.get(t)
            if j is None:
                j = len(states)
                index[t] = j
                states.append(t)
                succ.append([])
                dq.append(j)
            succ[i].append(j)
    return states, succ


def guaranteed_check(f, b, max_view):
    """P-FENCE-G and P-EXEC-G. From every state reachable with cooperative
    Byzantine witnesses, the Byzantine witnesses fall silent. Withdrawal is then
    attainable by honest witnesses alone iff (n-b) - #honest FINAL(C) >= q, and
    execution iff (n-b) - #honest FENCE >= q together with a reachable PREPARE
    certificate. The first equivalence is checked against a fresh exhaustive
    exploration from each such state (certificates already formed remain)."""
    coop = Model(f, b, 'A', ('C',), max_view)
    silent = Model(f, b, 'A', ('C',), max_view, byz_signs=False)
    states, _, _ = explore(coop)
    mism_wd = 0
    cache = {}
    for s in states:
        if s not in cache:
            sub, succ = explore_from(silent, s)
            cache[s] = any(Model.fence_cert(t) for t in sub)
        predicted = Model.fence_cert(s) or (len(s[0]) - Model.honest_final_c(s)) >= coop.q
        if cache[s] != predicted:
            mism_wd += 1
    return dict(f=f, n=coop.n, byzantine=b, max_view=max_view, states=len(states),
                p_fence_g_mismatches=mism_wd)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=Path(__file__).resolve().parent / 'results')
    ap.add_argument('--quick', action='store_true')
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    runs = []
    configs = []
    for b in range(0, 3):          # f = 1: b in {0, 1 (=f), 2 (=f+1)}
        configs.append((1, b, 'A', ('C',), 1, 0))
        configs.append((1, b, 'V', ('C', 'R'), 1, 0))
    for b, r, mv in ((0, 1, 1), (1, 1, 1), (0, 2, 0)):   # b + r = f, f + 1, f + 1
        configs.append((1, b, 'A', ('C',), mv, r))
    if not a.quick:
        for b in range(0, 4):      # f = 2: b in {0, 1, 2 (=f), 3 (=f+1)}
            configs.append((2, b, 'A', ('C',), 1, 0))
            configs.append((2, b, 'V', ('C', 'R'), 1, 0))
        for b, r in ((1, 1), (0, 2), (2, 1), (1, 2), (0, 3)):   # b + r = f or f + 1
            configs.append((2, b, 'A', ('C',), 0, r))
    for cfg in configs:
        t0 = time.perf_counter()
        _, _, _, res = check(*cfg)
        res['seconds'] = round(time.perf_counter() - t0, 3)
        runs.append(res)
        print(json.dumps({k: v for k, v in res.items() if not k.endswith('trace') and not k.endswith('counterexample')}), flush=True)
    guar = []
    for f, bs in ((1, (0, 1)), (2, (0, 1, 2))):
        if a.quick and f == 2:
            continue
        for b in bs:
            guar.append(guaranteed_check(f, b, 1 if f == 1 else 0))
            print(json.dumps(guar[-1]), flush=True)
    summary = dict(description='Exhaustive explicit-state model checking with symmetry reduction',
                   runs=runs, guaranteed_withdrawal=guar)
    (a.out / 'MODEL_CHECK.json').write_text(json.dumps(summary, indent=1) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
