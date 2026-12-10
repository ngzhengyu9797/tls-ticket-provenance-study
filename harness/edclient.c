/* Early-data policy client (included by tk.c). One process per application request, so all state is reloaded from disk every time.
 *   tk ed-authority DIR                                   generate the authority key pair (fixture): DIR/authority.key, DIR/authority.pub
 *   tk ed-snapshot KEYFILE OUT VERSION ISSUED EXPIRES GROUPS    sign a policy snapshot (fixture)
 *   tk ed-accept STATE SNAPSHOT                           client: verify and install a snapshot
 *   tk ed-send STATE PORT MODE NOW MYGROUP OTHERGROUP REQBYTES CAP MARGIN    (env TK_CA)
 *        MODE = stock | off | agecap | check | policyonly.  NOW = the client's clock (controllable).  CAP = age cap in seconds (agecap).
 *        MARGIN = seconds subtracted from the policy expiry to allow for a slow client clock (check, policyonly).
 *        check:      per-ticket group history; early data needs a current snapshot and an approved contributor in the history.
 *        policyonly: no group history. A ticket is tagged with the approved-group list in force when its chain began; when the
 *                    list changes (or the tag is missing) the ticket is retired and replaced through a full handshake over approved groups.
 *        env TK_CLOCK_ADVANCE=N: every clock read after the first returns NOW+N (time passing during the handshake).
 * Outcomes: early (request accepted as 0-RTT), 1rtt, unsent (handshake completed, no application bytes written in this attempt).
 * State directory: authority.pub (pinned), policy.snap, policy.high, session.sess, session.meta (history, chain start, policy tag). */
#include "edpolicy.h"
#include <poll.h>
#include <fcntl.h>

typedef struct { conn_t c; long now, chain; int tickets; char tag[512], newtag[512]; } edconn_t;
static long ed_base, ed_reads;
static long ed_clock(void) { const char *a = getenv("TK_CLOCK_ADVANCE"); return ed_base + ((ed_reads++ && a) ? atol(a) : 0); }   /* conn_t first: msg_cb reads it through the same ex_data slot */
static int ed_new_sess_cb(SSL *s, SSL_SESSION *sess) {
    edconn_t *e = SSL_get_ex_data(s, cidx); char fn[512], h[256] = "";
    if (SSL_session_reused(s)) strcpy(h, e->c.psk_c);          /* history is recomputed, never copied from a verdict */
    if (e->c.kex) add_c(h, grp(s));
    long chain = SSL_session_reused(s) ? e->chain : e->now;    /* age-cap baseline: age is carried across renewals */
    snprintf(fn, sizeof fn, "%s/session.sess", e->c.dir); FILE *f = fopen(fn, "w"); PEM_write_SSL_SESSION(f, sess); fclose(f);
    snprintf(fn, sizeof fn, "%s/session.meta", e->c.dir); f = fopen(fn, "w"); fprintf(f, "%s\n%ld\n%s\n", h, chain, SSL_session_reused(s) ? e->tag : e->newtag); fclose(f);
    e->tickets++; return 0;
}
/* read until the server's reply (want_reply) and its tickets have arrived, or a short timeout */
static int ed_drain(SSL *s, int fd, edconn_t *e, int want_reply) {
    char buf[256]; int got = 0, want_t = SSL_session_reused(s) ? 1 : 2;   /* OpenSSL sends one ticket on resumption, two otherwise */
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);                   /* return after a ticket instead of blocking for data */
    for (int spins = 0; spins < 40 && (e->tickets < want_t || (want_reply && !got)); spins++) {
        if (!SSL_pending(s)) { struct pollfd p = { fd, POLLIN, 0 }; if (poll(&p, 1, 50) <= 0) continue; }
        int r = SSL_read(s, buf, sizeof buf);
        if (r > 0) got = 1; else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) break;
    }
    return got;
}
typedef struct { int ok, resumed, kex, hrr, early_sent, early_ok, delivered; char group[64], sess_h[256]; } edres_t;
/* One TLS connection. early!=0: send the request as early data. Returns with the connection open in *out / *fdout. */
static void ed_connect(SSL_CTX *ctx, int port, const char *dir, const char *groups, SSL_SESSION *sess, const char *hist, long chain, long now,
                       const char *req, int reqlen, int early, edconn_t *e, edres_t *r, SSL **out, int *fdout, const char *tag, const char *newtag) {
    memset(e, 0, sizeof *e); memset(r, 0, sizeof *r); e->c.dir = dir; e->now = now; e->chain = chain; snprintf(e->tag, sizeof e->tag, "%s", tag); snprintf(e->newtag, sizeof e->newtag, "%s", newtag);
    SSL *s = SSL_new(ctx); SSL_set_ex_data(s, cidx, e); SSL_set1_host(s, "localhost");
    if (!SSL_set1_groups_list(s, groups)) { ERR_print_errors_fp(stderr); exit(1); }
    if (sess) { SSL_set_session(s, sess); strcpy(e->c.psk_c, hist); }
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1; struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (void *)&a, sizeof a)) { perror("connect"); exit(1); }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); SSL_set_fd(s, fd);
    size_t w; r->ok = 1;
    if (early) { if (SSL_write_early_data(s, req, reqlen, &w)) r->early_sent = (int)w; else r->ok = 0; }
    if (r->ok && SSL_connect(s) <= 0) r->ok = 0;
    if (r->ok) { r->resumed = SSL_session_reused(s); r->kex = e->c.kex; r->hrr = e->c.hrr;
        r->early_ok = early && SSL_get_early_data_status(s) == SSL_EARLY_DATA_ACCEPTED;
        snprintf(r->group, sizeof r->group, "%s", r->kex ? grp(s) : "-");
        if (r->resumed) strcpy(r->sess_h, hist);
        if (r->kex) add_c(r->sess_h, grp(s)); }
    else ERR_print_errors_fp(stderr);
    *out = s; *fdout = fd;
}
static void ed_log(int n, const edres_t *r, int had, int offered, const char *hist) {
    printf("edconn n=%d ok=%d had=%d offered=%d resumed=%d kex=%d hrr=%d group=%s early_sent=%d early_ok=%d delivered=%d ticket_hist=[%s] sess_hist=[%s]\n",
           n, r->ok, had, offered, r->resumed, r->kex, r->hrr, r->group, r->early_sent, r->early_ok, r->delivered, hist, r->sess_h);
}
/* policy-only release: current snapshot, fresh key exchange over an approved group, and (if resumed) a ticket obtained under the same list */
static int ed_po_release(const edp_state *st, long now, long margin, const edres_t *r, const char *tag) {
    int p = edp_policy_state(st, now, margin); if (p != EDP_SEND) return p;
    if (!r->kex || !edp_in_list(st->snap.groups, r->group)) return EDP_NOT_APPROVED;
    if (r->resumed && strcmp(tag, st->snap.groups)) return EDP_NOT_APPROVED;
    return EDP_SEND;
}
static int ed_send(int argc, char **argv) {
    if (argc < 11) return 2;
    const char *dir = argv[2]; int port = atoi(argv[3]); const char *mode = argv[4]; ed_base = atol(argv[5]); long now = ed_clock();
    const char *mine = argv[6], *other = argv[7]; int reqlen = atoi(argv[8]); long cap = atol(argv[9]), margin = atol(argv[10]);
    int m_po = !strcmp(mode, "policyonly"), m_check = !strcmp(mode, "check") || m_po, m_off = !strcmp(mode, "off"), m_cap = !strcmp(mode, "agecap");
    char *req = malloc(reqlen); memset(req, 'r', reqlen); req[reqlen - 1] = '\n';
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method()); SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(ctx, ed_new_sess_cb); SSL_CTX_set_msg_callback(ctx, msg_cb);
    if (!SSL_CTX_load_verify_locations(ctx, getenv("TK_CA"), NULL)) { ERR_print_errors_fp(stderr); return 1; }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    /* persisted state: ticket, its history, chain start, policy */
    char fn[512], hist[256] = "", tag[512] = "", newtag[512] = ""; long chain = now; SSL_SESSION *sess = NULL;
    snprintf(fn, sizeof fn, "%s/session.sess", dir); FILE *f = fopen(fn, "r");
    if (f) { sess = PEM_read_SSL_SESSION(f, NULL, NULL, NULL); fclose(f); }
    snprintf(fn, sizeof fn, "%s/session.meta", dir); f = fopen(fn, "r");
    if (f) { if (fgets(hist, sizeof hist, f)) hist[strcspn(hist, "\n")] = 0; else hist[0] = 0; if (fscanf(f, "%ld\n", &chain) != 1) chain = now;
        if (fgets(tag, sizeof tag, f)) tag[strcspn(tag, "\n")] = 0; else tag[0] = 0; fclose(f); }
    edp_state st; if (m_check && !edp_load(&st, dir)) { fprintf(stderr, "no pinned authority key\n"); return 1; }

    /* decision before SSL_write_early_data */
    int can_early = sess && SSL_SESSION_get_max_early_data(sess) > 0, early = 0, offer = sess != NULL; const char *why = "stock";
    if (!sess) why = "no-ticket";
    else if (m_off) why = "early-data-disabled";
    else if (m_cap) { if (now - chain < cap) { early = can_early; why = "within-age-cap"; } else { offer = 0; why = "age-cap-reached"; } }
    else if (m_po) { int d = edp_policy_state(&st, now, margin);
        if (d == EDP_SEND) d = !*tag ? EDP_NO_HISTORY : strcmp(tag, st.snap.groups) ? EDP_NOT_APPROVED : EDP_SEND;
        early = can_early && d == EDP_SEND; why = edp_reason[d];
        if (d == EDP_NO_HISTORY || d == EDP_NOT_APPROVED) { offer = 0; why = d == EDP_NO_HISTORY ? "ticket-tag-missing" : "ticket-retired-policy-changed"; } }
    else if (m_check) { int d = edp_may_send_early(&st, now, margin, hist); early = can_early && d == EDP_SEND; why = edp_reason[d]; }
    else early = can_early;
    /* release rule, evaluated with a fresh clock reading after the handshake */
#define ED_RELEASE(r) (!m_check ? EDP_SEND : !m_po ? edp_may_release(&st, ed_clock(), margin, (r).sess_h) : ed_po_release(&st, ed_clock(), margin, &(r), tag))
    /* tag for a ticket chain that starts now: the approved list, if the policy is current */
    if (m_po && edp_policy_state(&st, now, margin) == EDP_SEND) snprintf(newtag, sizeof newtag, "%s", st.snap.groups);

    /* groups offered: a client with a policy offers only groups it approves (last known list if the snapshot has expired) */
    char gl[200];
    if (m_check && st.have) { int a = edp_in_list(st.snap.groups, mine), b = edp_in_list(st.snap.groups, other);
        if (a && b) snprintf(gl, sizeof gl, "%s:%s", mine, other); else snprintf(gl, sizeof gl, "%s", a ? mine : other);
        if (!a && !b) { printf("edsend now=%ld mode=%s decision=%s outcome=unsent reason=no-approved-group conns=0 rt=-1\n", now, mode, why); return 0; } }
    else snprintf(gl, sizeof gl, "%s:%s", mine, other);

    edconn_t e; edres_t r; SSL *s; int fd, conns = 1, rt; const char *outcome = "unsent", *reason = why;
    ed_connect(ctx, port, dir, gl, offer ? sess : NULL, hist, chain, now, req, reqlen, early, &e, &r, &s, &fd, m_po ? tag : "", newtag);
    rt = 1 + r.hrr;
    if (!r.ok) { ed_log(1, &r, sess != NULL, offer, hist); printf("edsend now=%ld mode=%s decision=%s outcome=error reason=handshake conns=1 rt=-1\n", now, mode, why); return 1; }
    if (r.early_ok) { rt = 0; outcome = "early"; r.delivered = 1; ed_drain(s, fd, &e, 1); ed_log(1, &r, sess != NULL, offer, hist); }
    else {
        /* deferred (or rejected) request: release only if this connection is established to meet policy */
        int rel = ED_RELEASE(r);
        if (rel == EDP_SEND) { if (SSL_write(s, req, reqlen) > 0 && ed_drain(s, fd, &e, 1)) { outcome = "1rtt"; r.delivered = 1; } else outcome = "error"; ed_log(1, &r, sess != NULL, offer, hist); }
        else if (rel == EDP_NOT_APPROVED || rel == EDP_NO_HISTORY) {
            /* policy is current but this connection has no approved contributor: full handshake without the ticket */
            ed_drain(s, fd, &e, 0); ed_log(1, &r, sess != NULL, offer, hist); SSL_shutdown(s); SSL_free(s); close(fd);
            ed_connect(ctx, port, dir, gl, NULL, "", now, now, req, reqlen, 0, &e, &r, &s, &fd, "", newtag); conns = 2; rt += 1 + r.hrr;
            if (r.ok && (rel = ED_RELEASE(r)) == EDP_SEND && SSL_write(s, req, reqlen) > 0 && ed_drain(s, fd, &e, 1)) { outcome = "1rtt"; r.delivered = 1; }
            else { ed_drain(s, fd, &e, 0); reason = (rel == EDP_NOT_APPROVED || rel == EDP_NO_HISTORY) ? "connection-not-approved" : edp_reason[rel]; }
            ed_log(2, &r, 0, 0, "");
        } else { ed_drain(s, fd, &e, 0); reason = edp_reason[rel]; ed_log(1, &r, sess != NULL, offer, hist); }   /* policy not current: hold; the ticket is still renewed */
    }
    printf("edsend now=%ld mode=%s decision=%s outcome=%s reason=%s conns=%d rt=%d\n", now, mode, why, outcome, reason, conns, strcmp(outcome, "unsent") ? rt : -1);
    SSL_shutdown(s); SSL_free(s); close(fd); if (sess) SSL_SESSION_free(sess);
    return 0;
}
static int ed_main(int argc, char **argv) {
    char fn[512];
    if (!strcmp(argv[1], "ed-authority") && argc == 3) {
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"); if (!k) return 1;
        snprintf(fn, sizeof fn, "%s/authority.key", argv[2]); FILE *f = fopen(fn, "w"); if (!f) return 1; PEM_write_PrivateKey(f, k, NULL, NULL, 0, NULL, NULL); fclose(f);
        snprintf(fn, sizeof fn, "%s/authority.pub", argv[2]); f = fopen(fn, "w"); PEM_write_PUBKEY(f, k); fclose(f); return 0;
    }
    if (!strcmp(argv[1], "ed-snapshot") && argc == 8) {
        FILE *f = fopen(argv[2], "r"); if (!f) return 1; EVP_PKEY *k = PEM_read_PrivateKey(f, NULL, NULL, NULL); fclose(f); if (!k) return 1;
        edp_snapshot s = {0}; s.version = atol(argv[4]); s.issued = atol(argv[5]); s.expires = atol(argv[6]); snprintf(s.groups, sizeof s.groups, "%s", argv[7]);
        return edp_write_signed(k, &s, argv[3]) ? 0 : 1;
    }
    if (!strcmp(argv[1], "ed-accept") && argc == 4) {
        edp_state st; if (!edp_load(&st, argv[2])) { printf("edaccept result=rejected reason=no-pinned-key\n"); return 1; }
        const char *why = edp_accept(&st, argv[3]);
        if (why) { printf("edaccept result=rejected reason=%s have=%d version=%ld\n", why, st.have, st.have ? st.snap.version : 0); return 1; }
        printf("edaccept result=accepted version=%ld issued=%ld expires=%ld groups=%s\n", st.snap.version, st.snap.issued, st.snap.expires, st.snap.groups); return 0;
    }
    if (!strcmp(argv[1], "ed-send")) return ed_send(argc, argv);
    return 2;
}
