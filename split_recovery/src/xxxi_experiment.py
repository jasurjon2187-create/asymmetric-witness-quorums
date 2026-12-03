"""Reproducible synthetic enumeration, local cost and evidence-size study.

Never interpret recorded scenarios as bank frequencies, WAN latencies or safety proof.
"""
import argparse
import copy
import csv
import itertools
import json
import random
import statistics
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import WitnessGroup,QuorumPolicy,new_txn,signed_event,canon
from xxxi_core import RecoveryGroup


def output_csv(path,rows):
    rows=list(rows)
    with open(path,'w',encoding='utf-8',newline='') as f:
        if rows:
            writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)


def signed_history(group,ids,txid='tx-split'):
    logs=[]
    for i in ids:
        rows=group.nodes[i].db.execute('SELECT view,stage,digest,signature FROM votes WHERE txid=? ORDER BY view,stage',
                                       (txid,)).fetchall()
        logs.append({'id':i,'signed_vote_history':[dict(view=r[0],stage=r[1],digest=r[2],signature=r[3]) for r in rows]})
    return logs


def one_split(seed,f,mask,offline_count):
    rng=random.Random(seed*1009+mask*17+f*31+offline_count)
    u,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    tx=new_txn('tx-split','account-demo','payee-demo',100000)
    c=signed_event('COMMIT',tx,u,bank_key=b)
    r=signed_event('REVOKE',tx,u)
    g=RecoveryGroup(f,u.public_key(),b.public_key())
    legacy=WitnessGroup(QuorumPolicy(f),b.public_key(),u.public_key(),keys=g.keys)
    try:
        for i in range(g.policy.n):
            e=c if mask & (1<<i) else r
            if g.nodes[i].prepare(e,'tx-split',0) is None:raise AssertionError('valid initial prepare refused')
            if legacy.nodes[i].vote(e,legacy.policy_id,u.public_key(),b.public_key()) is None:
                raise AssertionError('valid XXX terminal vote refused')
        offline=tuple(sorted(rng.sample(range(g.policy.n),offline_count)))
        baseline_c=legacy.solicit(c,u.public_key(),offline=offline)
        baseline_r=legacy.solicit(r,u.public_key(),offline=offline)
        legacy_recovered=int(baseline_c['status']=='CERTIFIED' or baseline_r['status']=='CERTIFIED')
        if legacy_recovered:raise AssertionError('legacy split should be blocked')
        alive=[i for i in range(g.policy.n) if i not in offline]
        rng.shuffle(alive)
        order=alive+list(offline)
        vc,contacts=g.start_view('tx-split',1,order=order,offline=offline)
        if vc is None or not g.check_view_cert(vc,'tx-split',1):raise AssertionError('no valid recovery certificate')
        if g.safe_value(vc,'tx-split',1) is not None:raise AssertionError('unexpected lock for split')
        # The full-history alternative is snapshotted *at view-change time*;
        # do not include future view-1 PREPARE/FINAL signatures.
        history_at_view_change=signed_history(g,[z['id'] for z in vc['reports']])
        pqc,pcontacts=g.prepare_round(r,'tx-split',1,vc,order=order,offline=offline)
        if pqc is None:raise AssertionError('recovery prepare failed')
        final,fcontacts=g.final_round(r,'tx-split',pqc,order=order,offline=offline)
        if final is None or not g.check_recovery_bundle(final,vc,'tx-split'):
            raise AssertionError('independent recovery bundle verification failed')
        if final['event']['kind']!='REVOKE':raise AssertionError('wrong decision')
        full_compact=dict(vc=vc,histories=history_at_view_change)
        bytes_compact=len(canon(vc))
        bytes_full=len(canon(full_compact))
        return dict(seed=seed,n=g.policy.n,f=f,q=g.policy.q,mask=mask,offline=offline_count,
                    legacy_terminal_recovery=legacy_recovered,new_recovery=1,conflicting_final=0,
                    statuses=len(vc['reports']),prepare_votes=len(pqc['votes']),final_votes=len(final['votes']),
                    vc_contacts=contacts,prepare_contacts=pcontacts,final_contacts=fcontacts,
                    compact_bytes=bytes_compact,full_q_history_bytes=bytes_full,
                    recovery_certificate_bytes=len(canon(final)),
                    auditor_bundle_bytes=len(canon({'final_qc':final,'view_cert':vc})),
                    saving_pct=round(100*(bytes_full-bytes_compact)/bytes_full,6))
    finally:
        g.close();legacy.close()


def normal_time_trial(f,trials):
    u,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    keys=[Ed25519PrivateKey.generate() for _ in range(3*f+1)]
    legacy=WitnessGroup(QuorumPolicy(f),b.public_key(),u.public_key(),keys=keys)
    new=RecoveryGroup(f,u.public_key(),b.public_key(),keys=keys)
    rows=[];rng=random.Random(20261106+f)
    try:
        for i in range(trials):
            tx=new_txn(f'normal-f{f}-{i:04d}','account-demo','payee-demo',100000)
            evt=signed_event('COMMIT',tx,u,bank_key=b)
            methods=['LEGACY_1ROUND','PREPARE_FINAL_2ROUND']
            rng.shuffle(methods)
            for method in methods:
                start=time.perf_counter_ns()
                if method=='LEGACY_1ROUND':
                    rc=legacy.solicit(evt,u.public_key())
                    valid=legacy.verify(rc['certificate'],u.public_key()) if rc['certificate'] else False
                    size=len(canon(rc['certificate']))
                    signed=legacy.policy.q
                else:
                    txid=tx['txn_id']
                    pqc,_=new.prepare_round(evt,txid)
                    fqc,_=new.final_round(evt,txid,pqc)
                    valid=new.check_final(fqc,txid) if fqc else False
                    size=len(canon(fqc))
                    signed=2*new.policy.q
                elapsed=(time.perf_counter_ns()-start)/1e6
                if not valid:raise AssertionError('normal result certificate invalid')
                rows.append(dict(f=f,n=3*f+1,q=2*f+1,trial=i,method=method,
                                 elapsed_ms=round(elapsed,6),certificate_bytes=size,signatures=signed))
    finally:
        legacy.close();new.close()
    return rows


def try_prior_final_locked(f):
    u,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    tx=new_txn('tx-locked','account-demo','payee-demo',100000)
    c=signed_event('COMMIT',tx,u,bank_key=b)
    r=signed_event('REVOKE',tx,u)
    g=RecoveryGroup(f,u.public_key(),b.public_key())
    try:
        pqc,_=g.prepare_round(c,'tx-locked')
        fqc,_=g.final_round(c,'tx-locked',pqc)
        if not g.check_final(fqc,'tx-locked'):raise AssertionError('old final not valid')
        count=0
        for combo in itertools.combinations(range(g.policy.n),g.policy.q):
            # Every combination gets an identical signed view status representation;
            # repeated requests are idempotent, and each subset has >=1 honest locked.
            vc,_=g.start_view('tx-locked',1,order=list(combo)+[i for i in range(g.policy.n) if i not in combo])
            if g.safe_value(vc,'tx-locked',1)!=c:
                raise AssertionError('conflicting previous final could be overridden')
            if g.nodes[combo[0]].prepare(r,'tx-locked',1,vc) is not None:
                raise AssertionError('revocation after old final was prepared')
            count+=1
        return count
    finally:g.close()


def run(out,seeds,timing_reps):
    out.mkdir(exist_ok=True,parents=True)
    rows=[]
    for f in (1,2):
        n=3*f+1
        # Exactly the split-first-vote masks from XXX that had no terminal QC.
        masks=[mask for mask in range(1<<n)
               if max(mask.bit_count(), n-mask.bit_count()) < 2*f+1]
        for seed in range(seeds):
            for mask in masks:
                for offline in (0,f):
                    rows.append(one_split(seed,f,mask,offline))
    output_csv(out/'XXXI_SPLIT_RECOVERY.csv',rows)
    times=normal_time_trial(1,timing_reps)+normal_time_trial(2,timing_reps)
    output_csv(out/'XXXI_NORMAL_TIMINGS.csv',times)
    lockchecks={str(f):try_prior_final_locked(f) for f in (1,2)}
    aggregated=[]
    for f in (1,2):
        r=[v for v in rows if v['f']==f]
        for off in (0,f):
            part=[v for v in r if v['offline']==off]
            aggregated.append(dict(f=f,n=3*f+1,q=2*f+1,offline=off,cases=len(part),
                recovered=sum(v['new_recovery'] for v in part),
                baseline_terminal_recovered=sum(v['legacy_terminal_recovery'] for v in part),
                compact_bytes_median=statistics.median(v['compact_bytes'] for v in part),
                full_history_bytes_median=statistics.median(v['full_q_history_bytes'] for v in part),
                savings_pct_median=round(statistics.median(v['saving_pct'] for v in part),4),
                cert_bytes_median=statistics.median(v['recovery_certificate_bytes'] for v in part),
                auditor_bundle_median=statistics.median(v['auditor_bundle_bytes'] for v in part)))
    output_csv(out/'XXXI_RECOVERY_AGGREGATES.csv',aggregated)
    normal=[]
    for f in (1,2):
        for method in ('LEGACY_1ROUND','PREPARE_FINAL_2ROUND'):
            subset=[x for x in times if x['f']==f and x['method']==method]
            ordered=sorted(x['elapsed_ms'] for x in subset)
            normal.append(dict(f=f,n=3*f+1,method=method,trials=len(subset),
               median_ms=round(statistics.median(ordered),4),p95_ms=round(ordered[min(len(ordered)-1,int(.95*len(ordered)))],4),
               certificate_bytes=statistics.median(x['certificate_bytes'] for x in subset),
               signatures=2*f+1 if method=='LEGACY_1ROUND' else 2*(2*f+1)))
    output_csv(out/'XXXI_NORMAL_AGGREGATES.csv',normal)
    summary=dict(version='XXXI.1',research_scope='single-process synthetic; no real network',
        assumptions='trusted registered user+bank keys, <=f faulty witnesses, durable locks, eventual q online for modeled recovery',
        split_masks={str(f):sum(1 for m in range(1<<(3*f+1)) if max(m.bit_count(),3*f+1-m.bit_count())<2*f+1) for f in (1,2)},
        split_cases=len(rows), recovered=sum(v['new_recovery'] for v in rows),
        independent_baseline_recovered=sum(v['legacy_terminal_recovery'] for v in rows),
        prior_final_lock_subset_checks=lockchecks,
        packets=aggregated,normal=normal,
        no_claim='NOT PBFT or HotStuff; not unconditional liveness or novel consensus; no external ledger settlement',
        negative_control='resetting terminal votes can create two contradictory real Ed25519 certificates')
    (out/'XXXI_SUMMARY.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps(summary,indent=2,ensure_ascii=False))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--out',default='results');parser.add_argument('--seeds',type=int,default=8)
    parser.add_argument('--timing-reps',type=int,default=100)
    args=parser.parse_args()
    run(Path(args.out),args.seeds,args.timing_reps)
