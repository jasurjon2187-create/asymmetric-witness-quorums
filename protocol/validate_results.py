"""Independent checks against stored raw CSV/JSON. Does not regenerate timings."""
import csv, json, itertools, statistics, math
from pathlib import Path
P=Path(__file__).resolve().parent
R=P/'results'
S=json.loads((R/'XXXII_SUMMARY.json').read_text())
F=json.loads((R/'XXXII_FUZZ.json').read_text())
with (R/'XXXII_SCENARIOS.csv').open() as f: sc=list(csv.DictReader(f))
with (R/'XXXII_TIMINGS.csv').open() as f: ti=list(csv.DictReader(f))
with (R/'XXXII_QUORUM_ENUMERATION.csv').open() as f: qu=list(csv.DictReader(f))
assert len(sc)==S['scenario_cases']==192
assert len(sc)*2==S['method_decisions']==384
assert len(ti)==S['timing_samples']==960
assert len(qu)==7
assert sum(int(r['configurations']) for r in qu)==S['enumerated_sets']==28400
assert all(int(r['unsafe_signer_intersections'])==0 for r in qu if int(r['bad_count'])<=int(r['f']))
assert {int(r['bad_count']):int(r['unsafe_signer_intersections']) for r in qu if int(r['f'])==1}[2]==12
assert {int(r['bad_count']):int(r['unsafe_signer_intersections']) for r in qu if int(r['f'])==2}[3]==210
for f in (1,2):
    for kind in ('CLEAN','PREPARED','SPLIT','AFTER_FINAL','PARTIAL_FINAL_F',
                 'PARTIAL_FINAL_FPLUS1','OFFLINE_F','OFFLINE_FPLUS1'):
        subset=[r for r in sc if int(r['f'])==f and r['scenario']==kind]
        assert len(subset)==12
        for col,name in [('baseline_certified','baseline_accepted'),('fence_certified','fence_accepted')]:
            assert sum(int(r[col]) for r in subset)==S['cases'][f'f{f}_{kind}'][name]
    for method in ('B0_TWO_PHASE','N1_FENCE','B2_ONE_PHASE'):
        rows=[r for r in ti if int(r['f'])==f and r['method']==method]
        assert len(rows)==160
        actual=statistics.median(float(r['local_ms']) for r in rows)
        reported=S['timing'][f'f{f}'][method]['median_ms']
        assert abs(actual-reported)<0.0001
assert F['trials']==512 and F['within_fault_conflicts']==0
assert len(F['beyond_fault_counterexamples'])==2
assert all(v['dual_certificates'] for v in F['beyond_fault_counterexamples'])
assert len(set((r['f'],r['rep'],r['method']) for r in ti))==len(ti)
summary=dict(ok=True,scenarios=len(sc),decisions=len(sc)*2,enumerated=sum(int(x['configurations']) for x in qu),
             local_measurements=len(ti),fuzz_trials=F['trials'],fuzz_dual=0,
             bad_key_counterexamples=2)
(R/'XXXII_VALIDATION.json').write_text(json.dumps(summary,indent=2))
print(json.dumps(summary,indent=2))
