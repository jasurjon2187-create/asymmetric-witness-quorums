"""Independent static cross-check of saved XXXIII CSV/JSON results.
No dependency on original experiment's execution code beyond file schemas.
"""
import csv,json,statistics,math
from pathlib import Path
ROOT=Path(__file__).resolve().parent
OUT=ROOT/'results'
def read(name):
    with open(OUT/name,newline='',encoding='utf-8') as f:return list(csv.DictReader(f))
def close(a,b,eps=1e-5):return abs(a-b)<eps

def validate():
    summary=json.loads((OUT/'XXXIII_SUMMARY.json').read_text(encoding='utf8'))
    scenarios=read('XXXIII_SCENARIOS.csv');times=read('XXXIII_TIMINGS.csv');sizes=read('XXXIII_SIZES.csv')
    faults=read('XXXIII_FAULTS.csv');hard=read('XXXIII_HARD_CRASHES.csv');avail=read('XXXIII_AVAILABILITY.csv');deliv=read('XXXIII_DELIVERY.csv')
    assert len(scenarios)==768
    assert len(times)==720 and len(faults)==32 and len(hard)==24 and len(avail)==13
    assert summary['scenario_cases']==len(scenarios)
    assert summary['time_samples']==len(times)
    assert summary['hard_crash_cases']==len(hard)
    assert all(int(x['unsafe_local_debit'])==0 for x in scenarios)
    assert all(int(x['expected_balance_delta'])==int(x['local_balance_delta']) for x in scenarios)
    assert all(int(x['exactly_one_ledger_entry'])==1 for x in faults)
    assert all(int(x['durable_ledger_entries_before_retry'])==int(x['expected_durable_entries']) and int(x['ledger_entries_after_retry'])==1 and x['child_exit_code']=='77' for x in hard)
    assert all(x['certificate_only_ledger_accept']=='1' for x in avail)
    assert all(int(x['online_quorum_checker_can_proceed'])==int(int(x['n'])-int(x['offline_witnesses'])>=int(x['q'])) for x in avail)
    assert len([x for x in scenarios if x['scenario']=='CORRUPT_LEDGER_SOURCE' and x['external_relay']=='HASH_MISMATCH|QUARANTINED'])==16
    assert len([x for x in scenarios if x['scenario']=='CORRUPT_LEDGER_SOURCE' and x['external_relay']=='DELIVERED'])==16
    assert len([x for x in scenarios if x['scenario']=='RELAY_LOST_ACK' and x['external_relay']=='ACK_LOST|DUPLICATE'])==32
    assert all(int(x['delivered'])==120 for x in deliv)
    for f in (1,2):
        entries={m:[r for r in times if int(r['f'])==f and r['method']==m] for m in ('NONE','FULL','REF')}
        assert all(len(x)==120 for x in entries.values())
        for m,rows in entries.items():
            ms=[float(r['local_apply_ms']) for r in rows]
            got=summary['timings'][f'f{f}'][m]
            assert close(statistics.median(ms),got['median_ms'])
            assert close(statistics.mean(ms),got['mean_ms'])
            assert all(int(r['external_evidence_packet_bytes'])>0 for r in rows)
        for r1,r2 in zip(entries['FULL'],entries['REF']):
            assert r1['rep']==r2['rep']
            assert r1['external_evidence_packet_bytes']==r2['external_evidence_packet_bytes']
            assert int(r2['local_outbox_row_bytes'])<int(r1['local_outbox_row_bytes'])
        paired={int(r['rep']):float(r['local_apply_ms']) for r in entries['FULL']}
        diffs=[float(r['local_apply_ms'])-paired[int(r['rep'])] for r in entries['REF']]
        assert close(statistics.mean(diffs),summary['timings'][f'f{f}']['REF_MINUS_FULL_PAIRED']['mean_diff_ms'])
        s={r['method']:r for r in sizes if int(r['f'])==f}
        assert len(s)==3
        assert int(s['FULL']['outbox_payload_bytes'])>int(s['REF']['outbox_payload_bytes'])>0
        assert int(s['FULL']['db_file_bytes'])>int(s['REF']['db_file_bytes'])
        assert int(s['REF']['external_evidence_total_bytes'])==int(s['FULL']['external_evidence_total_bytes'])
    return dict(validated=True,scenario_rows=len(scenarios),timings=len(times),faults=len(faults),
                hard_crashes=len(hard),availability=len(avail),source_corruption_full_delivered=16,
                source_corruption_ref_quarantined=16,unsafe_local_debits=0)
if __name__=='__main__':
    verdict=validate()
    (OUT/'XXXIII_VALIDATION.json').write_text(json.dumps(verdict,indent=2,ensure_ascii=False),encoding='utf8')
    print(json.dumps(verdict,ensure_ascii=False,indent=2))
