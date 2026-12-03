"""Genuine Ed25519 randomized adversarial-status exercises, synthetic only."""
import argparse
import copy
import json
import random
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import new_txn, signed_event
from xxxi_core import RecoveryGroup,status_signable,b64,msg,shahex,canon


def run(trials,seed=20261106):
    rng=random.Random(seed)
    results=dict(trials=trials,prior_final_cases=0,split_cases=0,malicious_status_resigned=0,
                 fake_bad_view_rejected=0,prior_final_invariant_ok=0,split_recovered=0,
                 forged_prepare_quorums=0)
    for trial in range(trials):
        f=rng.choice((1,2));n=3*f+1;q=2*f+1
        u,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        tx=new_txn(f'random-{trial:05d}','account','receiver',100000)
        c=signed_event('COMMIT',tx,u,bank_key=b)
        r=signed_event('REVOKE',tx,u)
        g=RecoveryGroup(f,u.public_key(),b.public_key())
        try:
            ids=list(range(n));rng.shuffle(ids)
            if trial%2==0:
                # A valid old FINAL certificate is protected in any later view.
                pqc,_=g.prepare_round(c,tx['txn_id'],order=ids)
                old,_=g.final_round(c,tx['txn_id'],pqc,order=ids)
                assert g.check_final(old,tx['txn_id'])
                rng.shuffle(ids)
                vc,_=g.start_view(tx['txn_id'],1,order=ids)
                assert vc and g.check_view_cert(vc,tx['txn_id'],1)
                # Up to f compromised witnesses report no lock, with real compromised keys.
                compromised=set(rng.sample(range(n),rng.randint(0,f)))
                adversarial=copy.deepcopy(vc)
                for row in adversarial['reports']:
                    if row['id'] in compromised:
                        row['lock']=None
                        row['signature']=b64(g.keys[row['id']].sign(
                            status_signable(g.policy_id,tx['txn_id'],1,None)))
                        results['malicious_status_resigned']+=1
                assert g.check_view_cert(adversarial,tx['txn_id'],1)
                assert g.safe_value(adversarial,tx['txn_id'],1)==c
                malicious_prepare=[]
                for node in g.nodes:
                    if node.wid in compromised:
                        s=b64(g.keys[node.wid].sign(msg('PREPARE',g.policy_id,tx['txn_id'],1,shahex(canon(r)))))
                    else:
                        s=node.prepare(r,tx['txn_id'],1,adversarial)
                    if s is not None:malicious_prepare.append({'id':node.wid,'signature':s})
                forged=g.prepare_qc(r,1,malicious_prepare)
                if g.check_prepare_qc(forged,tx['txn_id']):results['forged_prepare_quorums']+=1
                assert not g.check_prepare_qc(forged,tx['txn_id'])
                results['prior_final_invariant_ok']+=1
                results['prior_final_cases']+=1
            else:
                # All views split with no prepare QC, with up to f offline.
                ones=rng.sample(range(n),n//2)
                for i in range(n):
                    e=c if i in ones else r
                    assert g.nodes[i].prepare(e,tx['txn_id'],0)
                offline=set(rng.sample(range(n),rng.randint(0,f)))
                order=[i for i in ids if i not in offline]+[i for i in ids if i in offline]
                vc,_=g.start_view(tx['txn_id'],1,order=order,offline=offline)
                assert vc and g.check_view_cert(vc,tx['txn_id'],1)
                assert g.safe_value(vc,tx['txn_id'],1) is None
                bad=copy.deepcopy(vc)
                bad['reports'][0]['signature']=bad['reports'][1]['signature']
                assert not g.check_view_cert(bad,tx['txn_id'],1)
                results['fake_bad_view_rejected']+=1
                pqc,_=g.prepare_round(r,tx['txn_id'],1,vc,order=order,offline=offline)
                final,_=g.final_round(r,tx['txn_id'],pqc,order=order,offline=offline)
                assert g.check_recovery_bundle(final,vc,tx['txn_id'])
                results['split_recovered']+=1
                results['split_cases']+=1
        finally:g.close()
    return results

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--trials',type=int,default=512);p.add_argument('--out',default='results/XXXI_FUZZ.json')
    a=p.parse_args();out=run(a.trials);Path(a.out).parent.mkdir(exist_ok=True,parents=True)
    Path(a.out).write_text(json.dumps(out,indent=2)+'\n')
    print(json.dumps(out,indent=2))
