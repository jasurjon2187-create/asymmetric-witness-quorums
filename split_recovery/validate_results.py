"""Independent deterministic checks over exported XXXI results, no network."""
import csv
import json
import random
import statistics
from pathlib import Path

ROOT=Path(__file__).resolve().parent
R=ROOT/'results'

def read(name):
    with (R/name).open(newline='',encoding='utf-8') as f:return list(csv.DictReader(f))

def validate():
    meta=json.loads((R/'XXXI_SUMMARY.json').read_text(encoding='utf-8'))
    split=read('XXXI_SPLIT_RECOVERY.csv')
    normal=read('XXXI_NORMAL_TIMINGS.csv')
    agg=read('XXXI_RECOVERY_AGGREGATES.csv')
    fuzz=json.loads((R/'XXXI_FUZZ.json').read_text())
    assert meta['split_cases']==len(split)==1216
    assert all(int(r['new_recovery'])==1 for r in split)
    assert all(int(r['legacy_terminal_recovery'])==0 for r in split)
    assert all(int(r['conflicting_final'])==0 for r in split)
    assert all(int(r['statuses'])==2*int(r['f'])+1 for r in split)
    assert all(int(r['prepare_votes'])==int(r['final_votes'])==2*int(r['f'])+1 for r in split)
    assert all(int(r['full_q_history_bytes'])>int(r['compact_bytes']) for r in split)
    assert len(normal)==480 and len(agg)==4
    assert fuzz['trials']==512 and fuzz['split_recovered']==256 and fuzz['prior_final_invariant_ok']==256
    assert fuzz['forged_prepare_quorums']==0
    assert meta['prior_final_lock_subset_checks']=={'1':4,'2':21}
    report={'validated':True,'cases':len(split),'timings':len(normal),
            'fuzz_trials':fuzz['trials'],'locked_subset_checks':25,'paired_timing':[]}
    rng=random.Random(3112026)
    for f in (1,2):
        a={int(x['trial']):float(x['elapsed_ms']) for x in normal if int(x['f'])==f and x['method']=='LEGACY_1ROUND'}
        b={int(x['trial']):float(x['elapsed_ms']) for x in normal if int(x['f'])==f and x['method']=='PREPARE_FINAL_2ROUND'}
        assert len(a)==len(b)==120
        diff=[b[k]-a[k] for k in sorted(a)]
        bs=sorted(statistics.mean(rng.choices(diff,k=len(diff))) for _ in range(3000))
        report['paired_timing'].append({'n':3*f+1,'f':f,'pairs':len(diff),
           'mean_extra_ms':round(statistics.mean(diff),4),
           'bootstrap95_ms':[round(bs[74],4),round(bs[2924],4)],
           'note':'single-process repeated timings, different liveness guarantees'})
    (R/'XXXI_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2))
    return report
if __name__=='__main__':validate()
