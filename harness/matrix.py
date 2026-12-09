#!/usr/bin/env python3
"""Runs every case in stock / flush / selective mode. usage: matrix.py N OUTDIR"""
import json,sys,os,run
N=int(sys.argv[1]); OUT=sys.argv[2]; A='X25519MLKEM768'; H='x448_hqc3'; F='x25519_frodo640aes'; res=[]; port=[9800]
def go(case,desc,mode,kex,early,strict,ga,gb,wd=None,g2=None,unaware=False):
    port[0]+=1; os.environ.pop('TK_UNAWARE',None)
    if unaware: os.environ['TK_UNAWARE']='1'
    raw=os.path.join(OUT,'raw',f'{case}_{mode}')
    r=run.run(mode,kex,early,strict,ga,gb,30,50,N,port[0],wd,g2,raw); r['case']=case; r['desc']=desc; r['cfg']['unaware']=unaware; res.append(r)
    json.dump(r,open(os.path.join(raw,'summary.json'),'w'),indent=1)
    t,s=r['transition'],r['steady']
    print(f"{case:5} {mode:9} | T resumed {t['resumed']:4} full {t['full']:4} hrr {t['hrr']:4} p50 {t['p50_us']:5} p95 {t['p95_us']:5} cpu {t['srv_cpu_us_per_conn']:5} | S resumed {s['resumed']:4} p50 {s['p50_us']:5} p95 {s['p95_us']:5} cpu {s['srv_cpu_us_per_conn']:5} | fails {r['fails']}",flush=True)
M=('stock','flush','selective')
for m in M: go('R1','Replay: BSI Oct 2026 advice. No withdrawal (no ticket depends on Classic McEliece). dhe + 0-RTT',m,'dhe',1,0,A,H,wd='',g2=f'{A}:{H}')
for m in M: go('R2','Replay: Nov 2026 lattice result. No withdrawal (watch only). psk_ke',m,'ke',0,0,A,H,wd='',g2=f'{A}:{H}')
for m in M: go('HA','HYPOTHETICAL withdrawal of ML-KEM-768. psk_dhe_ke, 0-RTT off (library default path)',m,'dhe',0,0,A,H)
for m in M: go('HB','HYPOTHETICAL. psk_dhe_ke + 0-RTT, updated clients check lineage',m,'dhe',1,0,A,H)
for m in M: go('HB2','HYPOTHETICAL. psk_dhe_ke + 0-RTT, no client checks lineage',m,'dhe',1,0,A,H,unaware=True)
for m in M: go('HC','HYPOTHETICAL. psk_ke (PSK-only resumption)',m,'ke',0,0,A,H)
for m in M: go('HD','HYPOTHETICAL. Policy forbids any reuse of a ticket with withdrawn origin (models real-time recovery of the PSK). psk_dhe_ke',m,'dhe',0,1,A,H)
for m in M: go('HE','HYPOTHETICAL. psk_ke, approved group is FrodoKEM hybrid instead of HQC',m,'ke',0,0,A,F)
for m in M: go('HF','HYPOTHETICAL. Coarse label: both groups withdrawn but still negotiated, so the fallback also violates policy. psk_ke',m,'ke',0,0,A,F,wd=f'{A},{F}',g2=f'{A}:{F}')
json.dump(res,open(os.path.join(OUT,'results.json'),'w'),indent=1)
