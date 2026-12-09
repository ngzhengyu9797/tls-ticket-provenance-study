#!/usr/bin/env python3
"""Driver: P1 issue tickets -> switch to P2 -> transition reconnect -> steady reconnect.
usage: run.py MODE KEX EARLY STRICT GA GB PCT_B UPD_PCT N [port]"""
import subprocess, sys, os, signal, time, tempfile, re, json, shutil
def kv(line): return dict(p.split('=',1) for p in line.split()[1:] if '=' in p)
def pct(v,p):
    v=sorted(v); return v[min(len(v)-1,int(round(p/100*(len(v)-1))))] if v else 0
def run(mode,kex,early,strict,ga,gb,pct_b,upd,n,port=9200,withdraw=None,g2=None,rawdir=None):
    """withdraw: comma list of groups withdrawn at the switch (default: ga). g2: groups the server negotiates after the switch."""
    here=os.path.dirname(os.path.abspath(__file__)); tk=os.path.join(here,'tk')
    d=tempfile.mkdtemp(prefix='tk'); wd=ga if withdraw is None else withdraw
    ap=','.join(g for g in (ga,gb) if g not in wd.split(',')) or 'none'
    g2=g2 or ':'.join(g for g in (ga,gb) if g not in wd.split(',')) or gb
    ca=os.path.join(d,'server_cert.pem'); os.environ['TK_CA']=ca
    cmd=[tk,'server',str(port),mode,kex,str(early),str(strict),f'{ga}:{gb}',g2,ap,ca]
    srv=subprocess.Popen(cmd,stdout=open(os.path.join(d,'server.log'),'w'))
    while 'ready' not in open(os.path.join(d,'server.log')).read(): time.sleep(0.05)
    cmds=[' '.join(cmd)]
    def phase(name,apc,u):
        c=[tk,'client',str(port),d,'0',str(n),kex,str(early),str(u),apc,ga,gb,str(pct_b)]; cmds.append(' '.join(c))
        out=subprocess.run(c,capture_output=True,text=True)
        open(os.path.join(d,f'client_{name}.log'),'w').write(out.stdout+out.stderr)
        return [kv(l) for l in out.stdout.splitlines() if l.startswith('cli')]
    p1=phase('1_issue','*',0)
    srv.send_signal(signal.SIGUSR1); time.sleep(0.3)
    p2=phase('2_transition',ap,upd); p3=phase('3_steady',ap,upd)
    srv.terminate(); srv.wait(); lines=open(os.path.join(d,'server.log')).read().splitlines()
    if rawdir:
        os.makedirs(rawdir,exist_ok=True)
        for f in ('server.log','client_1_issue.log','client_2_transition.log','client_3_steady.log'): shutil.copy(os.path.join(d,f),rawdir)
        open(os.path.join(rawdir,'commands.txt'),'w').write('\n'.join(c.replace(d,'$TMP').replace(here,'.') for c in cmds)+'\n'+('TK_UNAWARE=1\n' if os.environ.get('TK_UNAWARE') else ''))
    shutil.rmtree(d)   # session files, metadata and the certificate are not kept
    sw=[i for i,l in enumerate(lines) if l.startswith('switched')][0]
    conns=[kv(l) for l in lines if l.startswith('conn') or l.startswith('fail')]
    after=[kv(l) for l in lines[sw+1:] if l.startswith('conn')]
    fails=sum(1 for l in lines if l.startswith('fail'))
    cpu_sw=int(kv(lines[sw])['cpu_us'])
    tr,st=after[:n],after[n:2*n]
    def summ(cli,srvc,cpu0):
        cpu1=int(srvc[-1]['cpu_us']) if srvc else cpu0
        had=sum(int(c['had']) for c in cli)
        return dict(conns=len(cli),ok=sum(int(c['ok']) for c in cli),
            resumed=sum(int(c['resumed']) for c in cli),
            full=sum(1 for c in cli if c['resumed']=='0'),
            hrr=sum(int(c['hrr']) for c in cli),
            bad_sess=sum(int(c['t_sess']) for c in srvc),
            bad_early_accepted=sum(int(c['t_early']) for c in srvc),
            bad_early_sent=sum(int(c['t_early_sent']) for c in cli),
            bad_auth=sum(int(c['t_auth']) for c in srvc),
            early_ok=sum(int(c['early_ok']) for c in cli),
            p50_us=pct([int(c['us']) for c in cli],50),p95_us=pct([int(c['us']) for c in cli],95),
            srv_cpu_us_per_conn=round((cpu1-cpu0)/max(1,len(srvc)))), cpu1
    s2,c2=summ(p2,tr,cpu_sw); s3,_=summ(p3,st,c2)
    # eligible = tickets whose lineage is clean under P2 (type-B clients)
    elig=sum(int(c['b']) for c in p2)
    s2['eligible']=elig; s2['eligible_resumed']=sum(1 for c in p2 if c['b']=='1' and c['resumed']=='1')
    return dict(cfg=dict(mode=mode,kex=kex,early=early,strict=strict,ga=ga,gb=gb,pct_b=pct_b,upd=upd,n=n,withdrawn=wd),
                p1=dict(p50_us=pct([int(c['us']) for c in p1],50)),transition=s2,steady=s3,fails=fails)
if __name__=='__main__':
    a=sys.argv; r=run(a[1],a[2],int(a[3]),int(a[4]),a[5],a[6],int(a[7]),int(a[8]),int(a[9]),int(a[10]) if len(a)>10 else 9200)
    print(json.dumps(r,indent=1))
