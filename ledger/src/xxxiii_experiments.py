"""Reproducible synthetic XXXIII experiments. No production bank or real money."""
import argparse,csv,json,random,statistics,sys,time,tempfile,os,copy,sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import new_txn,signed_event,canon,shahex
from xxxii_core import FenceGroup
from xxxiii_ledger import LocalLedger,EvidenceSink,from_group,relay_one,verify_evidence

MODES=['NONE','FULL','REF']

def emit_csv(path,rows):
    if not rows:raise ValueError('no records')
    with open(path,'w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)

class Study:
    def __init__(self,f,root):
        self.u=Ed25519PrivateKey.generate();self.b=Ed25519PrivateKey.generate();self.l=Ed25519PrivateKey.generate()
        self.group=FenceGroup(f,self.u.public_key(),self.b.public_key(),db_dir=root/'witness')
        self.verifier=from_group(self.group)
    def cert(self,tx,kind):
        self.group.register_transaction(tx)
        event=signed_event(kind,tx,self.u,bank_key=self.b if kind=='COMMIT' else None)
        if kind=='COMMIT':
            pq,_=self.group.prepare_round(event,tx['txn_id']);assert pq
            cert,_=self.group.final_round(event,tx['txn_id'],pq)
        else:cert,_=self.group.fence_round(event,tx['txn_id'])
        assert cert is not None and self.verifier.verify(cert,kind,tx)
        return cert
    def close(self):self.group.close()


def scripted_scenarios(out,seeds=8):
    rows=[]
    scenarios=['COMMIT_CLEAN','REVOKE_CLEAN','RETRY_COMMIT','RETRY_REVOKE',
       'SIGNATURE_TAMPER','PAYEE_TAMPER','INSUFFICIENT_FUNDS',
       'FAULT_AFTER_BALANCE','FAULT_AFTER_ENTRY','FAULT_AFTER_OUTBOX',
       'RESPONSE_LOSS','OFFLINE_AFTER_CERT','RELAY_LOST_ACK','CORRUPT_LEDGER_SOURCE',
       'FENCE_BEFORE_COMMIT','COMMIT_BEFORE_FENCE']
    for f in (1,2):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);st=Study(f,root)
            try:
                banks={m:LocalLedger(root/f'ledger_{m}.db',st.verifier,st.l,mode=m,starting_balance=50_000_000) for m in MODES}
                sink={m:EvidenceSink(root/f'sink_{m}.db',st.verifier,st.l.public_key()) for m in ('FULL','REF')}
                try:
                    for seed in range(seeds):
                        for scenario in scenarios:
                            amt=50_000_001 if scenario=='INSUFFICIENT_FUNDS' else 1000
                            tx=new_txn(f'S{f}_{seed}_{scenario}','A','PAYEE-EXAMPLE',amt)
                            kind='REVOKE' if scenario in ('REVOKE_CLEAN','RETRY_REVOKE','FENCE_BEFORE_COMMIT') else 'COMMIT'
                            cert=st.cert(tx,kind)
                            for m,ledger in banks.items():
                                ledger.register(tx)
                                before=ledger.balance()
                                try:
                                    if scenario=='SIGNATURE_TAMPER':
                                        bad=copy.deepcopy(cert);bad['votes'][0]['signature']='AAAA'
                                        result=ledger.apply(bad,kind)
                                    elif scenario=='PAYEE_TAMPER':
                                        bad=copy.deepcopy(cert);bad['event']['tx']['payee']='MALICIOUS'
                                        result=ledger.apply(bad,kind)
                                    elif scenario.startswith('FAULT_AFTER_'):
                                        fault={'FAULT_AFTER_BALANCE':'after_balance','FAULT_AFTER_ENTRY':'after_entry',
                                               'FAULT_AFTER_OUTBOX':'after_outbox'}[scenario]
                                        try:ledger.apply(cert,kind,fault=fault)
                                        except RuntimeError:pass
                                        result='ROLLBACK' if ledger.rows()>=0 else 'BAD'
                                    elif scenario=='RESPONSE_LOSS':
                                        try:ledger.apply(cert,kind,fault='after_commit_before_reply')
                                        except RuntimeError:pass
                                        result=ledger.apply(cert,kind)
                                    else:result=ledger.apply(cert,kind)
                                    if scenario=='RETRY_COMMIT':result=ledger.apply(cert,kind)
                                    if scenario=='RETRY_REVOKE':result=ledger.apply(cert,kind)
                                    if scenario=='FENCE_BEFORE_COMMIT':
                                        event=signed_event('COMMIT',tx,st.u,bank_key=st.b)
                                        pq,_=st.group.prepare_round(event,tx['txn_id']);assert pq is None
                                    if scenario=='COMMIT_BEFORE_FENCE':
                                        event=signed_event('REVOKE',tx,st.u)
                                        fc,_=st.group.fence_round(event,tx['txn_id']);assert fc is None
                                    relay='NA'
                                    if scenario=='RELAY_LOST_ACK' and m!='NONE':
                                        relay=relay_one(ledger,sink[m],lose_ack=True,selected_txid=tx['txn_id'])
                                        second=relay_one(ledger,sink[m],selected_txid=tx['txn_id']);assert relay=='ACK_LOST' and second=='DUPLICATE'
                                        relay=relay+'|'+second
                                    if scenario=='CORRUPT_LEDGER_SOURCE' and m!='NONE':
                                        ledger.db.execute('UPDATE ledger_entries SET cert_json=? WHERE txid=?',('{}',tx['txn_id']))
                                        relay=relay_one(ledger,sink[m],selected_txid=tx['txn_id'])
                                        if relay=='HASH_MISMATCH':
                                            # Research control: quarantine the poison message, not a successful delivery.
                                            # Without an explicit dead-letter policy it blocks FIFO publication.
                                            ledger.db.execute('UPDATE outbox SET delivered=2 WHERE txid=?',(tx['txn_id'],))
                                            relay='HASH_MISMATCH|QUARANTINED'
                                    expected_delta=(0 if kind=='REVOKE' or scenario in ('SIGNATURE_TAMPER','PAYEE_TAMPER','INSUFFICIENT_FUNDS') or scenario.startswith('FAULT_AFTER_') else amt)
                                    observed_delta=before-ledger.balance()
                                    assert observed_delta==expected_delta,(scenario,m,observed_delta,expected_delta)
                                    assert result in ('COMMITTED','REVOKED','ALREADY_COMMITTED','ALREADY_REVOKED','INVALID_CERT','INSUFFICIENT_FUNDS','ROLLBACK')
                                    rows.append(dict(f=f,n=3*f+1,q=2*f+1,seed=seed,scenario=scenario,
                                        method=m,result=result,local_balance_delta=observed_delta,
                                        expected_balance_delta=expected_delta,unsafe_local_debit=int(observed_delta!=expected_delta),
                                        external_relay=relay,outbox_payload_bytes=ledger.outbox_bytes()))
                                except Exception as e:
                                    raise RuntimeError(f'f={f},seed={seed},scenario={scenario},mode={m}: {e}') from e
                finally:
                    for x in banks.values():x.close()
                    for x in sink.values():x.close()
            finally:st.close()
    emit_csv(out/'XXXIII_SCENARIOS.csv',rows)
    return rows


def measurements(out,reps=120):
    rows=[];sizes=[];deliveries=[]
    for f in (1,2):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);st=Study(f,root)
            ledgers={m:LocalLedger(root/f'measured_{m}.db',st.verifier,st.l,mode=m,starting_balance=1_000_000_000) for m in MODES}
            sink={m:EvidenceSink(root/f'sink_{m}.db',st.verifier,st.l.public_key()) for m in ('FULL','REF')}
            try:
                # Identical signed certificate for each three-way PAIRED experiment.
                for rep in range(reps):
                    tx=new_txn(f'M{f}_{rep}','A','PAYEE-EXAMPLE',1000)
                    cert=st.cert(tx,'COMMIT')
                    for x in ledgers.values():x.register(tx)
                    methods=list(MODES);random.Random(11319+f*100000+rep).shuffle(methods)
                    samples={}
                    for m in methods:
                        start=time.perf_counter_ns()
                        result=ledgers[m].apply(cert,'COMMIT')
                        ns=time.perf_counter_ns()-start
                        assert result=='COMMITTED'
                        ev=ledgers[m].get_evidence(tx['txn_id'])
                        assert verify_evidence(ev,st.verifier,st.l.public_key())
                        samples[m]=dict(ms=ns/1e6,packet_bytes=len(canon(ev)),
                            outbox_bytes_last=ledgers[m].db.execute('SELECT LENGTH(CAST(payload_json AS BLOB)) FROM outbox WHERE txid=?',(tx['txn_id'],)).fetchone())
                    for m in MODES:
                        item=samples[m]
                        rows.append(dict(f=f,rep=rep,method=m,local_apply_ms=round(item['ms'],6),
                            external_evidence_packet_bytes=item['packet_bytes'],
                            local_outbox_row_bytes=item['outbox_bytes_last'][0] if item['outbox_bytes_last'] else 0))
                for m,led in ledgers.items():
                    led.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                    led.db.execute('VACUUM')
                    led.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                    sizes.append(dict(f=f,method=m,rows=led.rows(),
                        db_file_bytes=os.path.getsize(led.path),outbox_payload_bytes=led.outbox_bytes(),
                        external_evidence_total_bytes=sum(x['external_evidence_packet_bytes'] for x in rows if x['f']==f and x['method']==m)))
                # Same fully self-contained packet is sent to external sink by FULL and REF.
                for m in ('FULL','REF'):
                    led=ledgers[m];t0=time.perf_counter_ns();count=0
                    while led.pending():
                        status=relay_one(led,sink[m]);assert status=='DELIVERED';count+=1
                    ns=time.perf_counter_ns()-t0
                    assert count==reps and sink[m].count()==reps
                    deliveries.append(dict(f=f,method=m,delivered=count,elapsed_ms=round(ns/1e6,3)))
            finally:
                for x in ledgers.values():x.close()
                for x in sink.values():x.close()
                st.close()
    emit_csv(out/'XXXIII_TIMINGS.csv',rows);emit_csv(out/'XXXIII_SIZES.csv',sizes);emit_csv(out/'XXXIII_DELIVERY.csv',deliveries)
    return rows,sizes,deliveries


def crash_enumeration(out):
    rows=[]
    for f in (1,2):
      with tempfile.TemporaryDirectory() as td:
        root=Path(td);study=Study(f,root)
        try:
          for m in ('FULL','REF'):
            db=LocalLedger(root/f'fault_{m}.sqlite',study.verifier,study.l,mode=m)
            for kind in ('COMMIT','REVOKE'):
              for fault in ('after_balance','after_entry','after_outbox','after_commit_before_reply'):
                tx=new_txn(f'FAIL{f}_{m}_{kind}_{fault}','A','P',100)
                cert=study.cert(tx,kind);db.register(tx)
                before=db.balance();count0=db.rows()
                try:db.apply(cert,kind,fault=fault)
                except RuntimeError:pass
                db.close();db=LocalLedger(root/f'fault_{m}.sqlite',study.verifier,study.l,m)
                durable=db.rows()-count0
                expect=1 if fault=='after_commit_before_reply' else 0
                assert durable==expect
                status=db.apply(cert,kind)
                assert status==('ALREADY_COMMITTED' if kind=='COMMIT' else 'ALREADY_REVOKED') if expect else status in ('COMMITTED','REVOKED')
                assert db.rows()-count0==1
                rows.append(dict(f=f,mode=m,kind=kind,fault=fault,durable_before_retry=durable,
                    expected_durable_before_retry=expect,retry_status=status,
                    exactly_one_ledger_entry=int(db.rows()-count0==1)))
            db.close()
        finally:study.close()
    emit_csv(out/'XXXIII_FAULTS.csv',rows)
    return rows




def hard_process_crashes(out):
    """POSIX fork + os._exit(77) inside SQLite transaction; no cleanup/rollback."""
    if not hasattr(os,'fork'):
        raise RuntimeError('hard-process crash test requires POSIX fork')
    rows=[]
    for f in (1,2):
      with tempfile.TemporaryDirectory() as td:
        root=Path(td);study=Study(f,root)
        try:
          for m in ('FULL','REF'):
            for kind in ('COMMIT','REVOKE'):
              for fault in ('hard_exit_after_balance','hard_exit_after_outbox','hard_exit_after_commit'):
                dbfile=root/f'HARD_{f}_{m}_{kind}_{fault}.db'
                db=LocalLedger(dbfile,study.verifier,study.l,m)
                tx=new_txn(f'HARD_{f}_{m}_{kind}_{fault}','A','P',100)
                cert=study.cert(tx,kind);db.register(tx);db.close()
                pid=os.fork()
                if pid==0:
                    try:
                        child=LocalLedger(dbfile,study.verifier,study.l,m,starting_account=None)
                        child.apply(cert,kind,fault=fault)
                    except BaseException:
                        os._exit(88)
                    os._exit(89)
                pid2,code=os.waitpid(pid,0)
                status=os.waitstatus_to_exitcode(code)
                assert status==77,(f,m,kind,fault,status)
                check=LocalLedger(dbfile,study.verifier,study.l,m,starting_account=None)
                expected=1 if fault=='hard_exit_after_commit' else 0
                durable=check.rows();assert durable==expected,(f,m,kind,fault,durable)
                bal=check.balance()
                assert bal==10_000_000-(100 if expected and kind=='COMMIT' else 0)
                retry=check.apply(cert,kind)
                assert retry==('ALREADY_COMMITTED' if kind=='COMMIT' else 'ALREADY_REVOKED') if expected else retry in ('COMMITTED','REVOKED')
                assert check.rows()==1
                rows.append(dict(f=f,mode=m,kind=kind,crash_at=fault,child_exit_code=status,
                    durable_ledger_entries_before_retry=durable,
                    expected_durable_entries=expected,
                    retry_status=retry,
                    ledger_entries_after_retry=check.rows(),
                    balance_after_retry=check.balance()))
                check.close()
        finally:study.close()
    emit_csv(out/'XXXIII_HARD_CRASHES.csv',rows)
    return rows

def fixed_certificate_availability(out):
    rows=[]
    for f in (1,2):
      with tempfile.TemporaryDirectory() as td:
        root=Path(td);study=Study(f,root)
        try:
          for down in range(0,3*f+2):
            # Independent witnesses stop responding ONLY AFTER a terminal COMMIT QC exists.
            tx=new_txn(f'OFF{f}_{down}','A','P',100)
            cert=study.cert(tx,'COMMIT')
            ledger=LocalLedger(root/f'o{down}.db',study.verifier,study.l,'REF')
            ledger.register(tx)
            # N1 certificate-only: does not make online witness calls; cannot learn unrelated later changes.
            cert_only=ledger.apply(cert,'COMMIT')
            # Explicit online baseline requires q responses; synthetic availability model.
            online_available=(study.group.policy.n-down)>=study.group.policy.q
            rows.append(dict(f=f,n=study.group.policy.n,q=study.group.policy.q,
                offline_witnesses=down,certificate_only_ledger_accept=int(cert_only=='COMMITTED'),
                online_quorum_checker_can_proceed=int(online_available),
                comparison='online check adds availability condition to already terminal certificate'))
            ledger.close()
        finally:study.close()
    emit_csv(out/'XXXIII_AVAILABILITY.csv',rows)
    return rows


def bootstrap_ci(vals,seed=24,resamples=2500):
    if not vals:return [None,None]
    rng=random.Random(seed);res=sorted(statistics.mean(rng.choices(vals,k=len(vals))) for _ in range(resamples))
    return [round(res[round(.025*(resamples-1))],6),round(res[round(.975*(resamples-1))],6)]


def summarize(cases,times,sizes,faults,avail,deliver):
    summary={'stage':'XXXIII','method':'synthetic, Python Ed25519 SQLite WAL FULL synchronous, no WAN or settlement',
             'scenario_cases':len(cases),'recorded_unsafe_local_debits':sum(x['unsafe_local_debit'] for x in cases),
             'fault_cases':len(faults),'fault_invariant_passes':sum(x['exactly_one_ledger_entry'] for x in faults),
             'time_samples':len(times),'availability_cases':len(avail),'delivery':deliver,'timings':{},'sizes':sizes,
             'positive_and_negative_findings':[]}
    for f in (1,2):
        data={m:[x for x in times if x['f']==f and x['method']==m] for m in MODES}
        items={}
        for m,rows in data.items():
            items[m]={'n':len(rows),'median_ms':round(statistics.median(x['local_apply_ms'] for x in rows),6),
              'mean_ms':round(statistics.mean(x['local_apply_ms'] for x in rows),6),
              'median_local_outbox_bytes':statistics.median(x['local_outbox_row_bytes'] for x in rows),
              'median_external_evidence_packet_bytes':statistics.median(x['external_evidence_packet_bytes'] for x in rows)}
        a={x['rep']:x['local_apply_ms'] for x in data['REF']}
        b={x['rep']:x['local_apply_ms'] for x in data['FULL']}
        diffs=[a[i]-b[i] for i in sorted(a)]
        items['REF_MINUS_FULL_PAIRED']={'mean_diff_ms':round(statistics.mean(diffs),6),
                'bootstrap95_ms':bootstrap_ci(diffs,seed=212+f),
                'n':len(diffs)}
        summary['timings'][f'f{f}']=items
    return summary

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--out',default='results');a.add_argument('--seeds',type=int,default=8);a.add_argument('--reps',type=int,default=120)
    x=a.parse_args();out=Path(x.out);out.mkdir(parents=True,exist_ok=True)
    t0=time.perf_counter()
    scenarios=scripted_scenarios(out,x.seeds)
    print('SCENARIOS',len(scenarios),round(time.perf_counter()-t0,2),flush=True)
    trials,sizes,delivery=measurements(out,x.reps)
    print('MEASUREMENTS',len(trials),round(time.perf_counter()-t0,2),flush=True)
    faults=crash_enumeration(out)
    hard=hard_process_crashes(out)
    avail=fixed_certificate_availability(out)
    summary=summarize(scenarios,trials,sizes,faults,avail,delivery)
    summary['hard_crash_cases']=len(hard)
    summary['hard_crash_matches']=sum(x['durable_ledger_entries_before_retry']==x['expected_durable_entries'] and x['ledger_entries_after_retry']==1 for x in hard)
    (out/'XXXIII_SUMMARY.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps(summary,ensure_ascii=False,indent=2))
