#!/usr/bin/env python3
"""Early-data policy experiment. usage: edrun.py OUTDIR [PORT]
Part 1: every scenario in four client modes against a loopback server that keeps negotiating both groups
(the server never learns of the withdrawal, so the client is the only gate).
Part 2: full check against the policy-only client (no ticket history), on that server and on one that switches to B-only
at the withdrawal. Part 3: expiry-boundary test with the clock advancing during the handshake.
Every application request is a new
client process, so ticket, ticket history and policy state are reloaded from disk each time.
Ground truth is rebuilt here from the observed handshakes, independently of the client's stored history, and each
early-data flight is classified against the policy in force AT THE AUTHORITY at the true send time."""
import json, os, shutil, signal, subprocess, sys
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
log = open(os.path.join(OUT, 'events.log'), 'w'); checks = []; port = [PORT]
def start_server():
    port[0] += 1
    srv = subprocess.Popen([TK, 'server', str(port[0]), 'stock', 'dhe', '1', '0', f'{A}:{B}', B, '*', cert], stdout=subprocess.PIPE, text=True, env=env)
    assert srv.stdout.readline().strip() == 'ready'; return srv
def srv_line(srv):
    while True:
        s = srv.stdout.readline()
        if s.startswith(('conn', 'fail')): return s
def make_snaps(tag, tl):
    out = []
    for v, iss, exp, g in tl:
        p = os.path.join(auth, f'{tag}_v{v}.snap'); sh(TK, 'ed-snapshot', os.path.join(auth, 'authority.key'), p, str(v), str(iss), str(exp), g); out.append(p)
    return out
def run(tag, sc, tl, deliver, slow, margin, mode, switching):
    """One row: all clients, all send times, one fresh server. switching: the server drops group A at the withdrawal."""
    snaps = make_snaps(tag, tl); srv = start_server(); switched = False; lab = f"{sc}|{'switching' if switching else 'lagging'}|{mode}"
    d = os.path.join(OUT, 'state', f'{tag}_{mode}_{int(switching)}')
    k = dict(sent=0, accepted=0, elig=0, kept=0, ok0=0, rt=0, delivered=0, held=0, last=None, renew_after_expiry=0, post_expiry_early=0, b_first_early_after_refresh=None, first={})
    refresh = next((w for w in deliver if w is not None), None); T = {}
    try:
        for name, g, _ in CLIENTS:
            cd = os.path.join(d, name); os.makedirs(cd); shutil.copy(os.path.join(auth, 'authority.pub'), cd)
            print(f'{lab}|{name}|t=0|' + sh(TK, 'ed-accept', cd, snaps[0]).strip(), file=log); T[name] = set()
        for t in TIMES:
            if switching and not switched and t >= W: srv.send_signal(signal.SIGUSR1); switched = True
            for name, g, drop in CLIENTS:
                cd = os.path.join(d, name); other = B if g == A else A
                for vi, when in enumerate(deliver):          # policy updates that have reached this client by now
                    if when is not None and when <= t and not os.path.exists(os.path.join(cd, f'got{vi}')):
                        print(f'{lab}|{name}|t={t}|' + sh(TK, 'ed-accept', cd, snaps[vi + 1]).strip(), file=log); open(os.path.join(cd, f'got{vi}'), 'w').close()
                        if mode == 'check' and vi == 0 and sc == 'prompt' and not switching:   # an older or altered snapshot must not be installable afterwards
                            checks.append(('older snapshot refused after a newer one', 'older-than-highest' in sh(TK, 'ed-accept', cd, snaps[0], ok=(1,))))
                            bad = os.path.join(cd, 'tampered.snap'); open(bad, 'w').write(open(snaps[1]).read().replace(f'groups={B}', f'groups={A},{B}'))
                            checks.append(('altered snapshot refused', 'bad-signature' in sh(TK, 'ed-accept', cd, bad, ok=(1,))))
                meta = os.path.join(cd, 'session.meta')
                if drop and t == 700 and os.path.exists(meta):   # ticket kept, its metadata (history and policy tag) lost
                    ch = open(meta).read().split('\n')[1]; open(meta, 'w').write(f'\n{ch}\n\n')
                out = sh(TK, 'ed-send', cd, str(port[0]), mode, str(t - slow), g, other, str(REQ), str(L), str(margin), env=env)
                conns = [kv(l) for l in out.splitlines() if l.startswith('edconn')]; fin = kv([l for l in out.splitlines() if l.startswith('edsend')][0])
                ap = approved_at_authority(tl, t)
                for ci, c in enumerate(conns):
                    s = srv_line(srv); sv = kv(s); es, eo = int(c['early_sent']), c['early_ok'] == '1'
                    assert c['ok'] == '1', out
                    assert int(sv['early_bytes']) == (es if eo else 0), (out, s)
                    if s.startswith('conn'): assert sv['resumed'] == c['resumed'] and sv['group'] == c['group'], (out, s)
                    Tc = T[name] if c['offered'] == '1' else set(); bad = bool(Tc) and not (Tc & ap)
                    if ci == 0 and T[name] and (T[name] & ap): k['elig'] += 1; k['kept'] += eo
                    if eo and not bad: k['ok0'] += 1
                    if es and bad: k['sent'] += es; k['accepted'] += es if eo else 0; k['last'] = t
                    if es and t >= E + slow and deliver[0] is None and not os.path.exists(os.path.join(cd, 'got1')): k['post_expiry_early'] += es
                    if c['resumed'] == '1' and t >= E and mode in ('check', 'policyonly') and fin['outcome'] == 'unsent': k['renew_after_expiry'] += 1
                    if eo and name.startswith('B') and t >= REFRESH and k['b_first_early_after_refresh'] is None: k['b_first_early_after_refresh'] = t
                    T[name] = (Tc if c['resumed'] == '1' else set()) | ({c['group']} if c['kex'] == '1' else set())
                    print(f"{lab}|{name}|t={t}|conn={ci + 1} truth_before={sorted(Tc)} approved={sorted(ap)} prohibited_early={int(es and bad)} " + ' '.join(f'{a}={b}' for a, b in c.items()), file=log)
                if fin['outcome'] == 'unsent': k['held'] += 1
                else: k['delivered'] += 1; k['rt'] += int(fin['rt'])
                if refresh is not None and t >= refresh and name not in k['first']: k['first'][name] = (t, fin['outcome'], int(fin['rt']))
                print(f"{lab}|{name}|t={t}|" + ' '.join(f'{a}={b}' for a, b in fin.items()), file=log)
    finally:
        srv.terminate()
    return k

# ---- part 1: four modes, lagging server ----
rows = []
for si, (sc, desc, tl, deliver, slow, margin) in enumerate(SCEN):
    for mode in (MODES if not slow else ['check']):
        rows.append(dict(scenario=sc, desc=desc, mode=mode, **run(f's{si}', sc, tl, deliver, slow, margin, mode, False)))
# ---- part 2: ticket history against policy only, two servers ----
rows2 = []
def first(k, origin):
    f = [v for n, v in k['first'].items() if n.startswith(origin)]
    return f"{sum(o == 'early' for _, o, _ in f)} of {len(f)} in 0-RTT, {sum(r for _, o, r in f if o != 'unsent')} round trips" + (f", {sum(o == 'unsent' for _, o, _ in f)} unsent" if any(o == 'unsent' for _, o, _ in f) else '')
for si, (sc, desc, tl, deliver, slow, margin) in enumerate(SCEN[1:3], 1):
    for switching in (False, True):
        for mode in ('check', 'policyonly'):
            k = run(f'c{si}', sc, tl, deliver, slow, margin, mode, switching)
            rows2.append(dict(scenario=sc, server='B-only at withdrawal' if switching else 'lagging', mode=mode, firstA=first(k, 'A'), firstB=first(k, 'B'), **k))
# ---- part 3: the clock passes the expiry between the early-data decision and the deferred write ----
bt = []
for mode in ('check', 'policyonly'):
    for adv in (0, 2):
        srv = start_server(); cd = os.path.join(OUT, 'state', f'boundary_{mode}_{adv}'); os.makedirs(cd); shutil.copy(os.path.join(auth, 'authority.pub'), cd)
        sh(TK, 'ed-accept', cd, make_snaps('b', WD[:1])[0])
        out = sh(TK, 'ed-send', cd, str(port[0]), mode, str(E - 1), B, A, str(REQ), str(L), '0', env=dict(env, TK_CLOCK_ADVANCE=str(adv)))   # no ticket yet, so the request is deferred to after the handshake
        fin = kv([l for l in out.splitlines() if l.startswith('edsend')][0]); s = srv_line(srv); srv.terminate()
        bt.append(dict(mode=mode, decision_clock=E - 1, release_clock=E - 1 + adv, outcome=fin['outcome'], reason=fin['reason'], server_saw_request=s.startswith('conn')))
        print(f"boundary|{mode}|advance={adv}|" + out.strip().replace('\n', ' || '), file=log)
        checks.append((f'boundary {mode} advance {adv}', (fin['outcome'] == 'unsent' and not s.startswith('conn')) if adv else fin['outcome'] == '1rtt'))
log.close()
N = len(TIMES) * len(CLIENTS)
json.dump(dict(params=dict(L=L, withdrawal=W, first_expiry=E, refresh=REFRESH, end=END, req_bytes=REQ, sends_per_run=N), rows=rows, comparison=rows2, boundary=bt, checks=checks), open(os.path.join(OUT, 'results.json'), 'w'), indent=1)
md = []
md.append(f'Timeline in seconds: first snapshot valid 0 to {E}; withdrawal at the authority at {W}; late refresh at {REFRESH}; {N} scheduled requests of {REQ} bytes per row ({len(CLIENTS)} clients, {len(TIMES)} send times).')
md.append('"Unsent" = the handshake completed but no application bytes were written in that attempt. Each request is a new process; nothing is retried.')
md.append('')
md.append('## Part 1: four client modes, lagging server')
md.append('| Scenario | Mode | Prohibited early-data bytes sent | Of those, accepted by server | Last prohibited send (s) | Eligible connections that kept 0-RTT | Extra round trips for delivered requests (total) | Attempts left unsent |')
md.append('|---|---|---|---|---|---|---|---|')
for r in rows: md.append(f"| {r['scenario']} | {r['mode']} | {r['sent']} | {r['accepted']} | {r['last'] if r['last'] is not None else '-'} | {r['kept']}/{r['elig']} | {r['rt']} | {r['held']} |")
md.append('')
for r in rows:
    if r['mode'] == 'check' and r['scenario'].startswith(('missed', 'restart')):
        md.append(f"- {r['scenario']}: early-data bytes sent from expiry until refresh: {r['post_expiry_early']}; tickets renewed in attempts left unsent: {r['renew_after_expiry']}; first cohort-B 0-RTT after the refresh: {r['b_first_early_after_refresh']}")
md.append('')
md.append('## Part 2: ticket history (check) against policy only')
md.append('| Scenario | Server | Client | Prohibited early bytes sent | Accepted | Permitted requests delivered in 0-RTT | Extra round trips for delivered requests | Attempts left unsent | First reconnect after refresh, A-origin | First reconnect after refresh, B-origin |')
md.append('|---|---|---|---|---|---|---|---|---|---|')
for r in rows2: md.append(f"| {r['scenario']} | {r['server']} | {r['mode']} | {r['sent']} | {r['accepted']} | {r['ok0']} | {r['rt']} | {r['held']} | {r['firstA']} | {r['firstB']} |")
md.append('')
md.append('## Part 3: clock advances during the handshake (decision at 3599, snapshot expires at 3600)')
md.append('| Client | Clock at release | Outcome | Reason | Server received a request |')
md.append('|---|---|---|---|---|')
for b in bt: md.append(f"| {b['mode']} | {b['release_clock']} | {b['outcome']} | {b['reason']} | {'yes' if b['server_saw_request'] else 'no'} |")
md.append('')
for n in dict.fromkeys(n for n, _ in checks):
    v = [ok for m, ok in checks if m == n]; md.append(f"- {n}: {sum(v)} of {len(v)} pass")
open(os.path.join(OUT, 'table.md'), 'w').write('\n'.join(md) + '\n'); print('\n'.join(md))
sys.exit(0 if all(ok for _, ok in checks) else 1)
