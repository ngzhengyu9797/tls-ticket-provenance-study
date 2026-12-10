#!/usr/bin/env python3
"""Early-data policy experiment. usage: edrun.py OUTDIR [PORT]
Runs every scenario in four client modes against one loopback server that keeps negotiating both groups
(the server never learns of the withdrawal, so the client is the only gate). Every application request is a new
client process, so ticket, ticket history and policy state are reloaded from disk each time.
Ground truth is rebuilt here from the observed handshakes, independently of the client's stored history, and each
early-data flight is classified against the policy in force AT THE AUTHORITY at the true send time."""
import json, os, shutil, subprocess, sys
OUT = os.path.abspath(sys.argv[1]); PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9700
H = os.path.dirname(os.path.abspath(__file__)); TK = os.path.join(H, 'tk')
A, B = 'X25519MLKEM768', 'x448_hqc3'
L, W, REFRESH, END, REQ = 3600, 1000, 4000, 5400, 512       # policy lifetime, withdrawal time, late refresh, end of timeline, request bytes
E = L                                                        # expiry of the snapshot every client starts with (issued at 0)
TIMES = sorted(set(list(range(100, END, 200)) + [E - 1, E])) # includes one second before expiry and expiry itself
CLIENTS = [('A1', A, 0), ('A2', A, 0), ('B1', B, 0), ('B2', B, 0), ('Am', A, 1), ('Bm', B, 1)]   # (name, first group, history deleted at t=700)
MODES = ['stock', 'off', 'agecap', 'check']
# authority timeline: (version, issued, expires, groups); a scenario says when each snapshot reaches the client (None = never)
WD = [(1, 0, L, f'{A},{B}'), (2, W, W + L, B), (3, REFRESH, REFRESH + L, B)]
NO = [(1, 0, L, f'{A},{B}'), (2, W, W + L, f'{A},{B}'), (3, REFRESH, REFRESH + L, f'{A},{B}')]
SCEN = [  # name, description, authority timeline, delivery times for v2 and v3, client clock slow by, margin
    ('control', 'No withdrawal; reissued snapshots arrive on time', NO, (W, REFRESH), 0, 0),
    ('prompt', 'A withdrawn at 1000; update arrives at once', WD, (W, REFRESH), 0, 0),
    ('missed', 'A withdrawn at 1000; client offline until 4000', WD, (None, REFRESH), 0, 0),
    ('restart', 'A withdrawn at 1000; update never arrives; tickets keep being renewed', WD, (None, None), 0, 0),
    ('missed, clock 120 s slow', 'As missed; client clock 120 s behind, no margin', WD, (None, REFRESH), 120, 0),
    ('missed, clock 120 s slow, margin 120', 'As missed; client clock 120 s behind, 120 s margin', WD, (None, REFRESH), 120, 120),
]
def kv(l): return dict(p.split('=', 1) for p in l.split()[1:] if '=' in p)
def sh(*a, env=None, ok=(0,)):
    r = subprocess.run(a, capture_output=True, text=True, env=env, timeout=60)
    if r.returncode not in ok: raise SystemExit(f'{a}: rc={r.returncode}\n{r.stdout}\n{r.stderr}')
    return r.stdout
def approved_at_authority(tl, t): return set([s for s in tl if s[1] <= t][-1][3].split(','))

shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
auth = os.path.join(OUT, 'authority'); os.makedirs(auth); sh(TK, 'ed-authority', auth)
cert = os.path.join(OUT, 'server_cert.pem'); env = dict(os.environ, TK_CA=cert, TK_EARLY_IS_REQ='1')
srv = subprocess.Popen([TK, 'server', str(PORT), 'stock', 'dhe', '1', '0', f'{A}:{B}', f'{A}:{B}', '*', cert], stdout=subprocess.PIPE, text=True, env=env)
assert srv.stdout.readline().strip() == 'ready'
rows = []; log = open(os.path.join(OUT, 'events.log'), 'w'); checks = []
try:
  for si, (sc, desc, tl, deliver, slow, margin) in enumerate(SCEN):
    snaps = []
    for v, iss, exp, g in tl:
        p = os.path.join(auth, f's{si}_v{v}.snap'); sh(TK, 'ed-snapshot', os.path.join(auth, 'authority.key'), p, str(v), str(iss), str(exp), g); snaps.append(p)
    for mode in (MODES if not slow else ['check']):
        d = os.path.join(OUT, 'state', f's{si}_{mode}'); k = dict(sent=0, accepted=0, elig=0, kept=0, rt=0, delivered=0, held=0, last=None, renew_after_expiry=0, post_expiry_early=0, b_first_early_after_refresh=None)
        T = {}
        for name, g, _ in CLIENTS:
            cd = os.path.join(d, name); os.makedirs(cd); shutil.copy(os.path.join(auth, 'authority.pub'), cd)
            print(f'{sc}|{mode}|{name}|t=0|' + sh(TK, 'ed-accept', cd, snaps[0]).strip(), file=log); T[name] = set()
        for t in TIMES:
            for name, g, drop in CLIENTS:
                cd = os.path.join(d, name); other = B if g == A else A
                for vi, when in enumerate(deliver):          # policy updates that have reached this client by now
                    if when is not None and when <= t and not os.path.exists(os.path.join(cd, f'got{vi}')):
                        print(f'{sc}|{mode}|{name}|t={t}|' + sh(TK, 'ed-accept', cd, snaps[vi + 1]).strip(), file=log); open(os.path.join(cd, f'got{vi}'), 'w').close()
                        if mode == 'check' and vi == 0 and sc == 'prompt':   # an older or altered snapshot must not be installable afterwards
                            checks.append(('older snapshot refused after a newer one', 'older-than-highest' in sh(TK, 'ed-accept', cd, snaps[0], ok=(1,))))
                            bad = os.path.join(cd, 'tampered.snap'); open(bad, 'w').write(open(snaps[1]).read().replace(f'groups={B}', f'groups={A},{B}'))
                            checks.append(('altered snapshot refused', 'bad-signature' in sh(TK, 'ed-accept', cd, bad, ok=(1,))))
                meta = os.path.join(cd, 'session.meta')
                if drop and t == 700 and os.path.exists(meta):   # ticket kept, its history lost
                    ch = open(meta).read().split('\n')[1]; open(meta, 'w').write(f'\n{ch}\n')
                out = sh(TK, 'ed-send', cd, str(PORT), mode, str(t - slow), g, other, str(REQ), str(L), str(margin), env=env)
                conns = [kv(l) for l in out.splitlines() if l.startswith('edconn')]; fin = kv([l for l in out.splitlines() if l.startswith('edsend')][0])
                ap = approved_at_authority(tl, t)
                for ci, c in enumerate(conns):
                    s = srv.stdout.readline(); sv = kv(s); es, eo = int(c['early_sent']), c['early_ok'] == '1'
                    assert c['ok'] == '1', out
                    assert int(sv['early_bytes']) == (es if eo else 0), (out, s)
                    if s.startswith('conn'): assert sv['resumed'] == c['resumed'] and sv['group'] == c['group'], (out, s)
                    Tc = T[name] if c['offered'] == '1' else set(); bad = bool(Tc) and not (Tc & ap)
                    if ci == 0 and T[name] and (T[name] & ap): k['elig'] += 1; k['kept'] += eo
                    if es and bad: k['sent'] += es; k['accepted'] += es if eo else 0; k['last'] = t
                    if es and t >= E + slow and deliver[0] is None and not os.path.exists(os.path.join(cd, 'got1')): k['post_expiry_early'] += es
                    if c['resumed'] == '1' and t >= E and mode == 'check' and fin['outcome'] == 'held': k['renew_after_expiry'] += 1
                    if eo and name.startswith('B') and t >= REFRESH and k['b_first_early_after_refresh'] is None: k['b_first_early_after_refresh'] = t
                    T[name] = (Tc if c['resumed'] == '1' else set()) | ({c['group']} if c['kex'] == '1' else set())
                    print(f"{sc}|{mode}|{name}|t={t}|conn={ci + 1} truth_before={sorted(Tc)} approved={sorted(ap)} prohibited_early={int(es and bad)} " + ' '.join(f'{a}={b}' for a, b in c.items()), file=log)
                if fin['outcome'] == 'held': k['held'] += 1
                else: k['delivered'] += 1; k['rt'] += int(fin['rt'])
                print(f"{sc}|{mode}|{name}|t={t}|" + ' '.join(f'{a}={b}' for a, b in fin.items()), file=log)
        rows.append(dict(scenario=sc, desc=desc, mode=mode, **k))
finally:
    srv.terminate()
log.close()
json.dump(dict(params=dict(L=L, withdrawal=W, first_expiry=E, refresh=REFRESH, end=END, req_bytes=REQ, sends_per_run=len(TIMES) * len(CLIENTS)), rows=rows, checks=checks), open(os.path.join(OUT, 'results.json'), 'w'), indent=1)
N = len(TIMES) * len(CLIENTS); md = []
md.append(f'Timeline in seconds: first snapshot valid 0 to {E}; withdrawal at the authority at {W}; late refresh at {REFRESH}; {N} requests of {REQ} bytes per run ({len(CLIENTS)} clients, {len(TIMES)} send times).')
md.append('')
md.append('| Scenario | Mode | Prohibited early-data bytes sent | Of those, accepted by server | Last prohibited send (s) | Eligible connections that kept 0-RTT | Extra round trips before the request (total) | Requests held |')
md.append('|---|---|---|---|---|---|---|---|')
for r in rows: md.append(f"| {r['scenario']} | {r['mode']} | {r['sent']} | {r['accepted']} | {r['last'] if r['last'] is not None else '-'} | {r['kept']}/{r['elig']} | {r['rt']} | {r['held']} |")
md.append('')
for r in rows:
    if r['mode'] == 'check' and r['scenario'].startswith(('missed', 'restart')):
        md.append(f"- {r['scenario']}: early-data bytes sent from expiry until refresh: {r['post_expiry_early']}; tickets renewed while the request was held: {r['renew_after_expiry']}; first cohort-B 0-RTT after the refresh: {r['b_first_early_after_refresh']}")
for n, ok in checks[:2]: md.append(f"- {n}: {'yes' if ok else 'NO'}")
open(os.path.join(OUT, 'table.md'), 'w').write('\n'.join(md) + '\n'); print('\n'.join(md))
sys.exit(0 if all(ok for _, ok in checks) else 1)
