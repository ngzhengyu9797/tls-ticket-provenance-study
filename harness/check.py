#!/usr/bin/env python3
"""Independent cross-check of the decision counts. usage: check.py OUTDIR
Does not use the harness's tainted() or the lineage stored in tickets. Inputs per connection:
  cohort (b = client first connected with the still-approved group B), upd (client has the new policy),
  and the observed handshake: resumed (API), kex (key_share seen in ServerHello), negotiated group, early data sent / accepted.
1. Rebuilds each client's ticket history in Python from the observed handshakes.
2. Classifies each use against the policy. 3. Compares with the harness counters and with a cohort-only prediction."""
import json,sys,os
def kv(l): return dict(p.split('=',1) for p in l.split()[1:] if '=' in p)
def load(p,pre): return [kv(l) for l in open(p).read().splitlines() if l.startswith(pre)]
out=sys.argv[1]; bad=0; rows=[]
for name in sorted(os.listdir(os.path.join(out,'raw'))):
    d=os.path.join(out,'raw',name); S=json.load(open(os.path.join(d,'summary.json'))); c=S['cfg']
    AP={g for g in (c['ga'],c['gb']) if g not in c['withdrawn'].split(',')}
    srv=load(os.path.join(d,'server.log'),'conn'); n=c['n']; assert len(srv)==3*n,(name,len(srv))
    L={}; res={}
    for ri,rnd in enumerate(('1_issue','2_transition','3_steady')):
        cl=load(os.path.join(d,f'client_{rnd}.log'),'cli'); sv=srv[ri*n:(ri+1)*n]; assert len(cl)==n
        k=dict(sent=0,accepted=0,conf=0,reuse=0,resumed=0,full=0,elig=0,elig_res=0)
        for x,y in zip(cl,sv):
            i=int(x['id']); assert x['ok']=='1' and x['resumed']==y['resumed'] and x['kex']==y['kex'] and x['group']==y['group'],(name,rnd,i)
            res_,kex,g=x['resumed']=='1',x['kex']=='1',x['group']
            T=L.get(i,set()); tbad=bool(T) and not (T&AP)
            if ri==0:
                assert not res_ and g==(c['gb'] if x['b']=='1' else c['ga']),(name,i)   # cohort really got the ticket it is labelled with
            else:
                k['sent']+=x['sent_early']=='1' and tbad; k['accepted']+=x['early_ok']=='1' and tbad
                k['reuse']+=res_ and tbad; k['elig']+=not tbad; k['elig_res']+=res_ and not tbad
            newL=(T if res_ else set())|({g} if kex else set())
            if ri>0: k['conf']+=not (newL&AP)
            k['resumed']+=res_; k['full']+=not res_; L[i]=newL
        res[rnd]=k
        if ri==1:   # cohort-only prediction for the transition round
            A=[x for x in cl if x['b']=='0']; Au=[x for x in A if x['upd']=='1']; An=[x for x in A if x['upd']=='0']
            m=c['mode']; pred={}
            if AP=={c['gb']}:
                if c['kex']=='ke': pred['conf']=len(An) if m=='stock' else 0
                if c['early']: pred['sent']=len(A) if c['unaware'] else len(An); pred['accepted']=len(Au) if (m=='stock' and c['unaware']) else 0
                pred['reuse']={'stock':len(A) if c['kex']=='dhe' else len(An),'flush':0,'selective':(len(A) if c['kex']=='dhe' else 0) if not c['strict'] else 0}[m]
                if c['early'] and c['kex']=='dhe' and m!='flush': pred['reuse']=len(Au)   # stale A clients hit HelloRetryRequest and lose the ticket
                pred['elig']=n-len(A); pred['elig_res']=0 if m=='flush' else n-len(A)
            for key,v in pred.items():
                if k[key]!=v: bad+=1; print('COHORT MISMATCH',name,key,k[key],v)
    t,s=res['2_transition'],res['3_steady']; H=S['transition']; HS=S['steady']
    for a,b_ in ((t['conf'],H['bad_sess']),(t['sent'],H['bad_early_sent']),(t['accepted'],H['bad_early_accepted']),(t['reuse'],H['bad_auth']),(t['resumed'],H['resumed']),(s['conf'],HS['bad_sess']),(s['accepted'],HS['bad_early_accepted'])):
        if a!=b_: bad+=1; print('HARNESS MISMATCH',name,a,b_)
    rows.append(dict(case=S['case'],mode=c['mode'],desc=S['desc'],transition=t,steady=s,p50=H['p50_us'],p95=H['p95_us'],cpu=H['srv_cpu_us_per_conn'],sp50=HS['p50_us'],sp95=HS['p95_us'],scpu=HS['srv_cpu_us_per_conn'],hrr=H['hrr']))
json.dump(rows,open(os.path.join(out,'checked.json'),'w'),indent=1)
print('| case | mode | 0-RTT sent on prohibited ticket | 0-RTT accepted on prohibited ticket | sessions without approved key material | reuse of withdrawn-origin ticket | approved-origin tickets resumed | full handshakes | steady: sessions without approved key material |')
print('|---|---|---|---|---|---|---|---|---|')
for r in rows:
    t=r['transition']; print(f"| {r['case']} | {r['mode']} | {t['sent']} | {t['accepted']} | {t['conf']} | {t['reuse']} | {t['elig_res']}/{t['elig']} | {t['full']} | {r['steady']['conf']} |")
print('mismatches:',bad); sys.exit(1 if bad else 0)
