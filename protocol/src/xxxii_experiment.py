"""Deterministic synthetic scenario counts plus paired LOCAL cryptographic timings.

No network, settlement or real user participation. All produced test data synthetic.
"""
import argparse, csv, json, random, statistics, time, hashlib, itertools
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import new_txn, signed_event, canon, QuorumPolicy, WitnessGroup
from xxxi_core import RecoveryGroup
from xxxii_core import FenceGroup


def jsize(obj):return len(canon(obj)) if obj is not None else 0

def setup(f, txid, witness_keys=None):
    user=Ed25519PrivateKey.generate();bank=Ed25519PrivateKey.generate()
    tx=new_txn(txid,'synthetic-account','synthetic-payee',47000)
    ce=signed_event('COMMIT',tx,user,bank_key=bank)
    re=signed_event('REVOKE',tx,user)
    if witness_keys is None:witness_keys=[Ed25519PrivateKey.generate() for _ in range(3*f+1)]
    b=RecoveryGroup(f,user.public_key(),bank.public_key(),keys=witness_keys)
    n=FenceGroup(f,user.public_key(),bank.public_key(),keys=witness_keys)
    n.register_transaction(tx)
    return user,bank,tx,ce,re,b,n


def split_prepare(g,ce,re,txid, f):
    # Forced unsynchronised first PREPAREs, none becomes FINAL.
    n=g.policy.n;k=n//2
    for i in range(k):g.nodes[i].prepare(ce,txid,0)
    for i in range(k,n):g.nodes[i].prepare(re,txid,0)


def baseline_revoke(g,re,txid, scenario, ce, offline, f):
    cost=0; cert=None; view=0; view_cert=None
    if scenario=='PREPARED':
        pq,_=g.prepare_round(ce,txid);assert pq
    elif scenario=='SPLIT':
        split_prepare(g,ce,re,txid,f)
    elif scenario in ('AFTER_FINAL','PARTIAL_FINAL_F','PARTIAL_FINAL_FPLUS1'):
        pq,_=g.prepare_round(ce,txid); assert pq
        k=g.policy.q if scenario=='AFTER_FINAL' else (f if scenario=='PARTIAL_FINAL_F' else f+1)
        for i in range(k):assert g.nodes[i].final(ce,txid,pq)
    if scenario in ('PREPARED','SPLIT','AFTER_FINAL','PARTIAL_FINAL_F','PARTIAL_FINAL_FPLUS1'):
        view=1
        # Choose unlocked witnesses first if fewer than q are locked on COMMIT.
        if scenario in ('PARTIAL_FINAL_F','PARTIAL_FINAL_FPLUS1'):
            k=f if scenario=='PARTIAL_FINAL_F' else f+1
            order=list(range(k,g.policy.n))+list(range(k))
        else:order=list(range(g.policy.n))
        view_cert,c=g.start_view(txid,1,order=order,offline=offline);cost+=c
    if view==1 and view_cert is None:
        return False,cost,0,0
    pq,c=g.prepare_round(re,txid,view,view_cert,offline=offline)
    cost+=c
    if pq is not None:
        cert,c=g.final_round(re,txid,pq,offline=offline)
        cost+=c
    return (cert is not None and g.check_final(cert,txid)),cost,jsize(cert),1 if view else 0


def candidate_revoke(g,re,txid,scenario,ce,offline,f):
    if scenario=='PREPARED':
        pq,_=g.prepare_round(ce,txid);assert pq
    elif scenario=='SPLIT':split_prepare(g,ce,re,txid,f)
    elif scenario in ('AFTER_FINAL','PARTIAL_FINAL_F','PARTIAL_FINAL_FPLUS1'):
        pq,_=g.prepare_round(ce,txid);assert pq
        k=g.policy.q if scenario=='AFTER_FINAL' else (f if scenario=='PARTIAL_FINAL_F' else f+1)
        for i in range(k):assert g.nodes[i].final(ce,txid,pq)
    cert,c=g.fence_round(re,txid,offline=offline)
    good=cert is not None and g.check_fence(cert,txid)
    if good:
        # A new COMMIT FINAL certificate cannot be formed once receipt accepted.
        if scenario=='PREPARED':
            pq2=g.prepare_qc(ce,0,[])
        else:pq2,_=g.prepare_round(ce,txid)
        if pq2 is not None and g.check_prepare_qc(pq2,txid):
            fc,_=g.final_round(ce,txid,pq2)
            assert fc is None
    return good,c,jsize(cert)


def scenarios(out,seeds=12):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    kinds=['CLEAN','PREPARED','SPLIT','AFTER_FINAL','PARTIAL_FINAL_F',
           'PARTIAL_FINAL_FPLUS1','OFFLINE_F','OFFLINE_FPLUS1']
    rows=[]
    for f in (1,2):
        for seed in range(seeds):
            for kind in kinds:
                txid=f'XXXII-{f}-{seed}-{kind}'
                u,bank,tx,ce,re,b,n=setup(f,txid)
                try:
                    offline=(set(range(f)) if kind=='OFFLINE_F'
                             else set(range(f+1)) if kind=='OFFLINE_FPLUS1' else set())
                    b_good,b_cost,b_len,views=baseline_revoke(b,re,txid,kind,ce,offline,f)
                    n_good,n_cost,n_len=candidate_revoke(n,re,txid,kind,ce,offline,f)
                    rows.append(dict(f=f,n=3*f+1,q=2*f+1,seed=seed,scenario=kind,
                        baseline_certified=int(b_good),fence_certified=int(n_good),
                        baseline_witness_contacts=b_cost, fence_witness_contacts=n_cost,
                        baseline_final_json_bytes=b_len, fence_json_bytes=n_len,
                        baseline_viewchange=int(bool(views))))
                finally:b.close();n.close()
    with open(out/'XXXII_SCENARIOS.csv','w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    return rows


def exhaustive():
    rows=[]
    for f in (1,2):
        n=3*f+1;q=2*f+1;U=set(range(n))
        quorums=[set(x) for x in itertools.combinations(range(n),q)]
        for bad_count in range(f+2):
            valid=0;violations=0;total=0
            for bad in itertools.combinations(range(n),bad_count):
                bad=set(bad)
                for a in quorums:
                    for b in quorums:
                        total+=1
                        if (a&b).issubset(bad):violations+=1
                        else:valid+=1
            rows.append(dict(f=f,n=n,q=q,bad_count=bad_count,
                             configurations=total, honest_intersection=valid,
                             unsafe_signer_intersections=violations))
    return rows


def bench(out,reps=160):
    out=Path(out);rows=[]
    for f in (1,2):
        user=Ed25519PrivateKey.generate();bank=Ed25519PrivateKey.generate()
        keys=[Ed25519PrivateKey.generate() for _ in range(3*f+1)]
        old=RecoveryGroup(f,user.public_key(),bank.public_key(),keys=keys)
        fence=FenceGroup(f,user.public_key(),bank.public_key(),keys=keys)
        fast=WitnessGroup(QuorumPolicy(f),bank.public_key(),user.public_key(),keys=keys)
        try:
            for i in range(reps):
                tx=new_txn(f'T-{f}-{i}','dummy-account','dummy-payee',40000)
                e=signed_event('REVOKE',tx,user)
                fence.register_transaction(tx)
                order=['B0_TWO_PHASE','N1_FENCE','B2_ONE_PHASE']
                random.Random(f*100000+i).shuffle(order)
                measured={}
                for label in order:
                    start=time.perf_counter_ns()
                    if label=='B0_TWO_PHASE':
                        pq,c1=old.prepare_round(e,tx['txn_id'])
                        cert,c2=old.final_round(e,tx['txn_id'],pq)
                        assert old.check_final(cert,tx['txn_id'])
                        req=c1+c2
                    elif label=='N1_FENCE':
                        cert,req=fence.fence_round(e,tx['txn_id'])
                        assert fence.check_fence(cert,tx['txn_id'])
                    else:
                        obj=fast.solicit(e,user.public_key())
                        cert=obj['certificate'];req=obj['contacted']
                        assert fast.verify(cert,user.public_key())
                    elapsed=(time.perf_counter_ns()-start)/1e6
                    measured[label]=(elapsed,req,jsize(cert))
                for k,(ms,req,size) in measured.items():
                    rows.append(dict(f=f,rep=i,method=k,local_ms=round(ms,6),
                                     witness_requests=req,certificate_bytes=size))
        finally:old.close();fence.close();fast.close()
    with open(out/'XXXII_TIMINGS.csv','w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    return rows


def summarize(scen,comb,times):
    summary=dict(stage='XXXII',scope='synthetic local Ed25519/SQLite, no WAN/ledger',
                 scenario_cases=len(scen),method_decisions=len(scen)*2,
                 enumerated_sets=sum(x['configurations'] for x in comb),
                 boundary=comb,timing_samples=len(times),cases={},timing={})
    for f in (1,2):
        for kind in sorted({x['scenario'] for x in scen}):
            r=[x for x in scen if x['f']==f and x['scenario']==kind]
            summary['cases'][f'f{f}_{kind}']=dict(n=len(r),
               baseline_accepted=sum(x['baseline_certified'] for x in r),
               fence_accepted=sum(x['fence_certified'] for x in r),
               baseline_contacts_median=statistics.median(x['baseline_witness_contacts'] for x in r),
               fence_contacts_median=statistics.median(x['fence_witness_contacts'] for x in r))
        m={}
        for method in ('B0_TWO_PHASE','N1_FENCE','B2_ONE_PHASE'):
            r=[x for x in times if x['f']==f and x['method']==method]
            m[method]=dict(n=len(r),median_ms=round(statistics.median(x['local_ms'] for x in r),4),
                           mean_ms=round(statistics.mean(x['local_ms'] for x in r),4),
                           witness_requests=statistics.median(x['witness_requests'] for x in r),
                           certificate_bytes=statistics.median(x['certificate_bytes'] for x in r))
        summary['timing'][f'f{f}']=m
        indexed={(x['rep'],x['method']):x['local_ms'] for x in times if x['f']==f}
        differences=[indexed[(i,'N1_FENCE')]-indexed[(i,'B0_TWO_PHASE')]
                     for i in range(m['N1_FENCE']['n'])]
        rng=random.Random(9082+f)
        boot=[statistics.mean(rng.choices(differences,k=len(differences))) for _ in range(2500)]
        boot.sort()
        summary['timing'][f'f{f}']['paired_diff_N1_minus_B0_ms']=dict(
           mean=round(statistics.mean(differences),4),
           bootstrap95=[round(boot[62],4),round(boot[2437],4)],
           repetitions=len(differences))
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',default='results');p.add_argument('--seeds',type=int,default=12);p.add_argument('--reps',type=int,default=160)
    a=p.parse_args();o=Path(a.out);o.mkdir(parents=True,exist_ok=True)
    scen=scenarios(o,a.seeds); comb=exhaustive();times=bench(o,a.reps)
    with open(o/'XXXII_QUORUM_ENUMERATION.csv','w',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=list(comb[0]));w.writeheader();w.writerows(comb)
    summary=summarize(scen,comb,times)
    (o/'XXXII_SUMMARY.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding='utf-8')
    print(json.dumps({'scenario_cases':len(scen),'timing_samples':len(times),'enumerated_sets':sum(x['configurations'] for x in comb),'timing':summary['timing']},indent=2))
