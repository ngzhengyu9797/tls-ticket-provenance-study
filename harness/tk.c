/* Two-ticket experiment harness: TLS 1.3 server and client on OpenSSL 3.5.
 * server: tk server PORT MODE(stock|flush|selective) KEX(dhe|ke) EARLY(0|1) STRICT(0|1) GROUPS_P1 GROUPS_P2 APPROVED_P2 CERT_OUT
 *         SIGUSR1 switches policy P1 -> P2.
 * client: tk client PORT DIR FIRST LAST KEX EARLY UPDATED_PCT APPROVED GROUP_A (env TK_CA = server certificate) GROUP_B PCT_B
 * early-data policy client: tk ed-authority | ed-snapshot | ed-accept | ed-send (see edclient.c, edpolicy.h)
 * Lineage ("contributors") = set of key-exchange groups, any one of which keeps the secret confidential. */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/provider.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

typedef struct { int hrr, kex, psk_used, early_ok; char psk_c[256]; char new_c[256]; int id; const char *dir; } conn_t;
static int cidx;
static char approved[512] = "*";   /* "*" = every group approved (before the policy change) */
static int policy_ver = 1, mode, kex_ke, early_on, strict;
static volatile sig_atomic_t want_switch;
enum { STOCK, FLUSH, SELECTIVE };

static int in_list(const char *list, const char *name) {
    size_t n = strlen(name); const char *p = list;
    while (*p) { const char *e = strchr(p, ','); size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == n && !strncasecmp(p, name, n)) return 1; if (!e) break; p = e + 1; }
    return 0;
}
/* tainted = no contributor is known to be approved. Missing or unrecognised history fails closed. */
static int tainted(const char *c, const char *ap) {
    if (!*c) return 1; if (!strcmp(ap, "*")) return 0;
    char b[256]; strncpy(b, c, 255); b[255] = 0;
    for (char *t = strtok(b, ","); t; t = strtok(NULL, ",")) if (in_list(ap, t)) return 0;
    return 1;
}
static void add_c(char *c, const char *name) {
    if (in_list(c, name)) return; if (*c) strncat(c, ",", 255 - strlen(c)); strncat(c, name, 255 - strlen(c));
}
static void msg_cb(int wr, int ver, int ct, const void *buf, size_t len, SSL *ssl, void *arg) {
    const unsigned char *p = buf; (void)wr; (void)ver; (void)arg;
    if (ct != 22 || len < 44 || p[0] != 2) return;
    conn_t *c = SSL_get_ex_data(ssl, cidx); if (!c) return;
    static const unsigned char hrr[4] = {0xCF, 0x21, 0xAD, 0x74};
    if (!memcmp(p + 6, hrr, 4)) { c->hrr = 1; return; }
    size_t o = 4 + 2 + 32; o += 1 + p[o]; o += 3; if (o + 2 > len) return;
    size_t el = (p[o] << 8) | p[o + 1]; o += 2; size_t end = o + el; if (end > len) end = len;
    while (o + 4 <= end) { int t = (p[o] << 8) | p[o + 1]; size_t l = (p[o + 2] << 8) | p[o + 3];
        if (t == 51) c->kex = 1; if (t == 41) c->psk_used = 1; o += 4 + l; }
}
static const char *grp(SSL *s) { const char *g = SSL_group_to_name(s, SSL_get_negotiated_group(s)); return g ? g : "?"; }

static void read_lineage(SSL_SESSION *ss, int *ver, char *lc);
/* ---------------- server ---------------- */
static int gen_cb(SSL *s, void *arg) {
    conn_t *c = SSL_get_ex_data(s, cidx); char c2[256] = "", ad[300]; (void)arg;
    if (SSL_session_reused(s) && !*c->psk_c) { int ver; read_lineage(SSL_get_session(s), &ver, c->psk_c); }
    if (SSL_session_reused(s)) strcpy(c2, c->psk_c);
    if (c->kex) add_c(c2, grp(s));
    strcpy(c->new_c, c2);
    snprintf(ad, sizeof ad, "%d;%s", policy_ver, c2);
    SSL_SESSION_set1_ticket_appdata(SSL_get_session(s), ad, strlen(ad) + 1);
    return 1;
}
static SSL_TICKET_RETURN dec_cb(SSL *s, SSL_SESSION *ss, const unsigned char *kn, size_t kl, SSL_TICKET_STATUS st, void *arg) {
    conn_t *c = SSL_get_ex_data(s, cidx); void *d; size_t l; (void)kn; (void)kl; (void)arg;
    if (st == SSL_TICKET_EMPTY || st == SSL_TICKET_NO_DECRYPT) return SSL_TICKET_RETURN_IGNORE_RENEW;
    int ver = 0; char lc[256] = "";
    if (SSL_SESSION_get0_ticket_appdata(ss, &d, &l) && l) sscanf((char *)d, "%d;%255s", &ver, lc);
    if (mode == FLUSH && ver < policy_ver) return SSL_TICKET_RETURN_IGNORE_RENEW;
    if (mode == SELECTIVE && tainted(lc, approved) && (kex_ke || strict)) return SSL_TICKET_RETURN_IGNORE_RENEW;
    strcpy(c->psk_c, lc);
    return st == SSL_TICKET_SUCCESS ? SSL_TICKET_RETURN_USE : SSL_TICKET_RETURN_USE_RENEW;
}
/* stateful tickets (OpenSSL default when 0-RTT is on): dec_cb is never called, so the server keeps its own
 * index of cached sessions and removes the refused ones from the cache at the policy switch. */
static SSL_SESSION **trk; static size_t ntrk, ctrk;
static void read_lineage(SSL_SESSION *ss, int *ver, char *lc) { void *d; size_t l; *ver = 0; lc[0] = 0;
    if (ss && SSL_SESSION_get0_ticket_appdata(ss, &d, &l) && l) sscanf((char *)d, "%d;%255s", ver, lc); }
static int srv_new_cb(SSL *s, SSL_SESSION *ss) { (void)s;
    if (ntrk == ctrk) { ctrk = ctrk ? ctrk * 2 : 4096; trk = realloc(trk, ctrk * sizeof *trk); }
    SSL_SESSION_up_ref(ss); trk[ntrk++] = ss; return 0; }
static void purge(SSL_CTX *ctx) { size_t k = 0;
    for (size_t i = 0; i < ntrk; i++) { int ver; char lc[256]; read_lineage(trk[i], &ver, lc);
        int drop = (mode == FLUSH && ver < policy_ver) || (mode == SELECTIVE && tainted(lc, approved) && (kex_ke || strict));
        if (drop) { SSL_CTX_remove_session(ctx, trk[i]); SSL_SESSION_free(trk[i]); } else trk[k++] = trk[i]; }
    ntrk = k; }
static int early_cb(SSL *s, void *arg) {
    conn_t *c = SSL_get_ex_data(s, cidx); (void)arg;
    int ver; if (!*c->psk_c) read_lineage(SSL_get_session(s), &ver, c->psk_c);
    if (mode == SELECTIVE && tainted(c->psk_c, approved)) return 0;
    return 1;
}
static void on_usr1(int x) { (void)x; want_switch = 1; }
static EVP_PKEY *mkcert(X509 **out) {
    EVP_PKEY *k = EVP_EC_gen("P-256"); X509 *x = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1); X509_gmtime_adj(X509_getm_notBefore(x), 0); X509_gmtime_adj(X509_getm_notAfter(x), 86400 * 30);
    X509_set_pubkey(x, k); X509_NAME *n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (unsigned char *)"localhost", -1, -1, 0); X509_set_issuer_name(x, n);
    X509_sign(x, k, EVP_sha256()); *out = x; return k;
}
static int server(int argc, char **argv) {
    if (argc < 11) return 2;
    int port = atoi(argv[2]); mode = !strcmp(argv[3], "flush") ? FLUSH : !strcmp(argv[3], "selective") ? SELECTIVE : STOCK;
    kex_ke = !strcmp(argv[4], "ke"); early_on = atoi(argv[5]); strict = atoi(argv[6]);
    const char *g1 = argv[7], *g2 = argv[8], *ap2 = argv[9], *certout = argv[10];
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    X509 *x; EVP_PKEY *k = mkcert(&x); SSL_CTX_use_certificate(ctx, x); SSL_CTX_use_PrivateKey(ctx, k);
    { FILE *cf = fopen(certout, "w"); PEM_write_X509(cf, x); fclose(cf); }   /* public certificate only; the key never leaves memory */
    if (!SSL_CTX_set1_groups_list(ctx, g1)) { ERR_print_errors_fp(stderr); return 1; }
    if (kex_ke) SSL_CTX_set_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX | SSL_OP_PREFER_NO_DHE_KEX);
    if (early_on) { SSL_CTX_set_max_early_data(ctx, 16384); SSL_CTX_set_allow_early_data_cb(ctx, early_cb, NULL); }
    SSL_CTX_set_session_ticket_cb(ctx, gen_cb, dec_cb, NULL);
    SSL_CTX_set_msg_callback(ctx, msg_cb);
    if (early_on) { SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER); SSL_CTX_sess_set_cache_size(ctx, 0); SSL_CTX_sess_set_new_cb(ctx, srv_new_cb); }
    struct sigaction sa = {0}; sa.sa_handler = on_usr1; sigaction(SIGUSR1, &sa, NULL); signal(SIGPIPE, SIG_IGN);
    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1; setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (void *)&a, sizeof a) || listen(ls, 128)) { perror("bind"); return 1; }
    printf("ready\n"); fflush(stdout);
    for (;;) {
        if (want_switch) { want_switch = 0; policy_ver = 2; strncpy(approved, ap2, 511);
            if (!SSL_CTX_set1_groups_list(ctx, g2)) ERR_print_errors_fp(stderr);
            if (early_on) purge(ctx);
            struct rusage ru; getrusage(RUSAGE_SELF, &ru);
            printf("switched cpu_us=%ld\n", (long)((ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000000L + ru.ru_utime.tv_usec + ru.ru_stime.tv_usec)); fflush(stdout); }
        int fd = accept(ls, NULL, NULL); if (fd < 0) { if (errno == EINTR) continue; break; }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        conn_t c = {0}; SSL *s = SSL_new(ctx); SSL_set_ex_data(s, cidx, &c); SSL_set_fd(s, fd);
        char buf[4096]; size_t n = 0, en = 0; int ok = 1;
        if (early_on) { for (;;) { int r = SSL_read_early_data(s, buf, sizeof buf, &n);
                if (r == SSL_READ_EARLY_DATA_ERROR) { ok = 0; break; } en += n; if (r == SSL_READ_EARLY_DATA_FINISH) break; } }
        if (ok && SSL_accept(s) <= 0) ok = 0;
        int ea = ok && SSL_get_early_data_status(s) == SSL_EARLY_DATA_ACCEPTED;
        /* TK_EARLY_IS_REQ: accepted early data is the whole request, so do not wait for a second one */
        int r = !ok ? -1 : (ea && en && getenv("TK_EARLY_IS_REQ")) ? 1 : SSL_read(s, buf, sizeof buf);
        struct rusage ru; getrusage(RUSAGE_SELF, &ru);
        long cpu = (long)((ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000000L + ru.ru_utime.tv_usec + ru.ru_stime.tv_usec);
        if (r > 0) { int reused = SSL_session_reused(s);
            /* ground truth, independent of mode */
            int t_sess = tainted(c.new_c, approved);
            int t_early = ea && tainted(c.psk_c, approved);
            int t_auth = reused && tainted(c.psk_c, approved);
            printf("conn pol=%d resumed=%d kex=%d hrr=%d group=%s early=%d psk=[%s] sess=[%s] t_sess=%d t_early=%d t_auth=%d cpu_us=%ld early_bytes=%zu\n",
                   policy_ver, reused, c.kex, c.hrr, c.kex ? grp(s) : "-", ea, c.psk_c, c.new_c, t_sess, t_early, t_auth, cpu, ea ? en : (size_t)0);
            SSL_write(s, "ok\n", 3);
        } else { printf("fail pol=%d cpu_us=%ld early_bytes=%zu\n", policy_ver, cpu, ea ? en : (size_t)0); }
        fflush(stdout); SSL_shutdown(s); SSL_free(s); close(fd);
    }
    return 0;
}

/* ---------------- client ---------------- */
static int new_sess_cb(SSL *s, SSL_SESSION *sess) {
    conn_t *c = SSL_get_ex_data(s, cidx); char fn[512], c2[256] = "";
    if (SSL_session_reused(s)) strcpy(c2, c->psk_c);
    if (c->kex) add_c(c2, grp(s));
    snprintf(fn, sizeof fn, "%s/%d.sess", c->dir, c->id); FILE *f = fopen(fn, "w"); PEM_write_SSL_SESSION(f, sess); fclose(f);
    snprintf(fn, sizeof fn, "%s/%d.meta", c->dir, c->id); f = fopen(fn, "w"); fprintf(f, "%s\n", c2); fclose(f);
    return 0;
}
static int client(int argc, char **argv) {
    if (argc < 13) return 2;
    int port = atoi(argv[2]); const char *dir = argv[3]; int first = atoi(argv[4]), last = atoi(argv[5]);
    int ke = !strcmp(argv[6], "ke"), early = atoi(argv[7]), upd_pct = atoi(argv[8]);
    const char *wd = argv[9], *ga = argv[10], *gb = argv[11]; int pct_b = atoi(argv[12]);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method()); SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(ctx, new_sess_cb); SSL_CTX_set_msg_callback(ctx, msg_cb);
    if (ke) SSL_CTX_set_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);
    if (!SSL_CTX_load_verify_locations(ctx, getenv("TK_CA"), NULL)) { ERR_print_errors_fp(stderr); return 1; }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    for (int i = first; i < last; i++) {
        /* deterministic per-client attributes */
        unsigned h = (unsigned)i * 2654435761u; int is_b = (int)((h >> 8) % 100) < pct_b; int updated = (int)((h >> 20) % 100) < upd_pct;
        char gl[128], fn[512], meta[256] = "";
        /* a client offers a key share for the group it used first; an updated client that knows the policy leads with the other */
        const char *mine = is_b ? gb : ga, *other = is_b ? ga : gb;
        if (updated && strcmp(wd, "*") && !in_list(wd, mine)) snprintf(gl, sizeof gl, "%s:%s", other, mine); else snprintf(gl, sizeof gl, "%s:%s", mine, other);
        conn_t c = {0}; c.id = i; c.dir = dir;
        SSL *s = SSL_new(ctx); SSL_set_ex_data(s, cidx, &c);
        SSL_set1_host(s, "localhost");
        if (!SSL_set1_groups_list(s, gl)) { ERR_print_errors_fp(stderr); return 1; }
        SSL_SESSION *sess = NULL; snprintf(fn, sizeof fn, "%s/%d.sess", dir, i); FILE *f = fopen(fn, "r");
        if (f) { sess = PEM_read_SSL_SESSION(f, NULL, NULL, NULL); fclose(f);
            snprintf(fn, sizeof fn, "%s/%d.meta", dir, i); f = fopen(fn, "r"); if (f) { if (!fgets(meta, sizeof meta, f)) meta[0] = 0; fclose(f); meta[strcspn(meta, "\n")] = 0; } }
        int t_psk = sess && tainted(meta, wd);
        int offer = sess != NULL, send_early = 0;
        /* client-side selective rule (only a client that has the new policy can apply it) */
        int aware = updated && !getenv("TK_UNAWARE");   /* unaware: new group order only, no lineage check */
        if (aware && t_psk && ke) offer = 0;
        if (offer) { SSL_set_session(s, sess); strcpy(c.psk_c, meta); }
        if (offer && early && SSL_SESSION_get_max_early_data(sess) > 0 && !(aware && t_psk)) send_early = 1;
        int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1; struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
        if (connect(fd, (void *)&a, sizeof a)) { perror("connect"); return 1; }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); SSL_set_fd(s, fd);
        size_t w; int ok = 1;
        if (send_early && !SSL_write_early_data(s, "early\n", 6, &w)) ok = 0;
        if (ok && SSL_connect(s) <= 0) ok = 0;
        char buf[256]; int r = -1;
        if (ok && SSL_write(s, "req\n", 4) > 0) r = SSL_read(s, buf, sizeof buf);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (r > 0) while (SSL_read(s, buf, sizeof buf) > 0) {}   /* drain to pick up tickets */
        long us = (t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000;
        int ea = ok && SSL_get_early_data_status(s) == SSL_EARLY_DATA_ACCEPTED;
        printf("cli id=%d group=%s b=%d upd=%d ok=%d had=%d offered=%d resumed=%d kex=%d hrr=%d sent_early=%d t_early_sent=%d early_ok=%d us=%ld\n",
               i, (ok && c.kex) ? grp(s) : "-", is_b, updated, r > 0, sess != NULL, offer, ok ? SSL_session_reused(s) : 0, c.kex, c.hrr, send_early, send_early && t_psk, ea, us);
        if (r <= 0) ERR_print_errors_fp(stderr);
        SSL_shutdown(s); SSL_free(s); close(fd); if (sess) SSL_SESSION_free(sess);
    }
    return 0;
}
#include "edclient.c"
int main(int argc, char **argv) {
    OSSL_PROVIDER_load(NULL, "default"); if (!OSSL_PROVIDER_load(NULL, "oqsprovider")) { ERR_print_errors_fp(stderr); return 1; }
    cidx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    if (argc > 1 && !strcmp(argv[1], "server")) return server(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "client")) return client(argc, argv);
    if (argc > 1 && !strncmp(argv[1], "ed-", 3)) return ed_main(argc, argv);
    return 2;
}
