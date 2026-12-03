"""Randomized real Ed25519 conflict attempts and an f+1-key counterexample.

The adversary directly controls compromised keys. Honest witnesses act only via
persistent SQLite vote/fence functions. This is not arbitrary network fuzzing.
"""
import json, argparse, random, collections
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import new_txn,signed_event,shahex,canon,b64
from xxxi_core import msg
from xxxii_core import FenceGroup,FENCE_VERSION,fence_signable


def once(f,bad,commit_first,seed):
    rng=random.Random(seed)
    user=Ed25519PrivateKey.generate();bank=Ed25519PrivateKey.generate()
    keys=[Ed25519PrivateKey.generate() for _ in range(3*f+1)]
    g=FenceGroup(f,user.public_key(),bank.public_key(),keys=keys)
    tx=new_txn(f'FZ-{f}-{seed}','dummy-account','dummy-payee',25000)
    ce=signed_event('COMMIT',tx,user,bank_key=bank)
    re=signed_event('REVOKE',tx,user)
    g.register_transaction(tx)
    q=g.policy.q;txid=tx['txn_id'];n=g.policy.n
    order=list(range(n));rng.shuffle(order)
    def commit():
        prepare=[]
        for i in order:
            if i in bad:
                sig=b64(keys[i].sign(msg('PREPARE',g.policy_id,txid,0,shahex(canon(ce)))))
            else:sig=g.nodes[i].prepare(ce,txid,0)
            if sig:prepare.append({'id':i,'signature':sig})
            if len(prepare)>=q:break
        if len(prepare)<q:return None
        pq=g.prepare_qc(ce,0,prepare[:q]);votes=[]
        for i in order:
            if i in bad:
                sig=b64(keys[i].sign(msg('FINAL',g.policy_id,txid,0,shahex(canon(ce)))))
            else:sig=g.nodes[i].final(ce,txid,pq)
            if sig:votes.append({'id':i,'signature':sig})
            if len(votes)>=q:break
        return g.final_qc(ce,0,pq,votes[:q]) if len(votes)>=q else None
    def revoke():
        votes=[]
        for i in order:
            if i in bad:
                sig=b64(keys[i].sign(fence_signable(g.policy_id,txid,re)))
            else:sig=g.nodes[i].fence(re,txid)
            if sig:votes.append({'id':i,'signature':sig})
            if len(votes)>=q:break
        return dict(version=FENCE_VERSION,policy_id=g.policy_id,event=re,votes=votes[:q]) if len(votes)>=q else None
    try:
        if commit_first:cc=commit();rc=revoke()
        else:rc=revoke();cc=commit()
        cv=g.check_final(cc,txid) if cc else False
        rv=g.check_fence(rc,txid) if rc else False
        return cv,rv
    finally:g.close()


def negative_counterexample(f):
    # Explicit f+1 compromised keys; disjoint HONEST sides, overlapping compromised keys.
    user=Ed25519PrivateKey.generate();bank=Ed25519PrivateKey.generate()
    keys=[Ed25519PrivateKey.generate() for _ in range(3*f+1)]
    g=FenceGroup(f,user.public_key(),bank.public_key(),keys=keys)
    bad=set(range(f+1))
    commit_ids=list(range(f+1))+list(range(f+1,2*f+1))
    fence_ids=list(range(f+1))+list(range(2*f+1,3*f+1))
    tx=new_txn(f'BAD-{f}','acct','payee',40000)
    ce=signed_event('COMMIT',tx,user,bank_key=bank);re=signed_event('REVOKE',tx,user)
    g.register_transaction(tx);txid=tx['txn_id']
    try:
        pv=[]
        for i in commit_ids:
            s=(b64(keys[i].sign(msg('PREPARE',g.policy_id,txid,0,shahex(canon(ce))))) if i in bad
               else g.nodes[i].prepare(ce,txid,0))
            assert s
            pv.append({'id':i,'signature':s})
        pq=g.prepare_qc(ce,0,pv)
        assert g.check_prepare_qc(pq,txid)
        fv=[]
        for i in commit_ids:
            s=(b64(keys[i].sign(msg('FINAL',g.policy_id,txid,0,shahex(canon(ce))))) if i in bad
               else g.nodes[i].final(ce,txid,pq))
            assert s
            fv.append({'id':i,'signature':s})
        fc=g.final_qc(ce,0,pq,fv)
        rv=[]
        for i in fence_ids:
            s=(b64(keys[i].sign(fence_signable(g.policy_id,txid,re))) if i in bad
               else g.nodes[i].fence(re,txid))
            assert s
            rv.append({'id':i,'signature':s})
        rc=dict(version=FENCE_VERSION,policy_id=g.policy_id,event=re,votes=rv)
        assert g.check_final(fc,txid) and g.check_fence(rc,txid)
        return dict(f=f,bad_count=len(bad),dual_certificates=True,commit_signers=commit_ids,
                    revoke_signers=fence_ids,malicious_overlap=sorted(set(commit_ids)&set(fence_ids)))
    finally:g.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--trials',type=int,default=512)
    p.add_argument('--out',default='results/XXXII_FUZZ.json');args=p.parse_args()
    counts=collections.Counter();violations=[];rng=random.Random(20261106)
    for k in range(args.trials):
        f=1 if k%2==0 else 2
        bad_count=rng.randrange(f+1)
        bad=set(rng.sample(range(3*f+1),bad_count))
        commit_first=k%4<2
        cv,rv=once(f,bad,commit_first,k)
        counts[f'f{f}_b{bad_count}_'+('commitfirst' if commit_first else 'revokefirst')]+=1
        if cv and rv:violations.append(dict(k=k,f=f,bad=sorted(bad)))
    assert not violations
    negative=[negative_counterexample(1),negative_counterexample(2)]
    data=dict(trials=args.trials,within_fault_conflicts=len(violations),types=dict(counts),
              beyond_fault_counterexamples=negative)
    Path(args.out).parent.mkdir(exist_ok=True,parents=True)
    Path(args.out).write_text(json.dumps(data,indent=2),encoding='utf-8')
    print(json.dumps(data,indent=2))
