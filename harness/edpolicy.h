/* Client-side early-data policy check for TLS 1.3 (header-only, OpenSSL 3.x libcrypto for Ed25519 only).
 *
 * A policy snapshot is a text file signed by a policy authority whose public key the client pins:
 *     version=<n>\nissued=<unix s>\nexpires=<unix s>\ngroups=<g1,g2,...>\nsig=<hex Ed25519 over the four lines above>\n
 * Rule: early data may be sent only if (1) the stored snapshot is current by the client's clock, and
 * (2) the ticket's recorded history contains a group the snapshot approves. Missing history fails closed.
 * The expiry is absolute and comes only from the signed snapshot; nothing a TLS connection does can move it.
 * The highest accepted version is persisted separately so an older snapshot cannot be re-installed.
 * Research code: not hardened, no file locking, state directory assumed private to one client. */
#ifndef EDPOLICY_H
#define EDPOLICY_H
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <unistd.h>

typedef struct { long version, issued, expires; char groups[512]; } edp_snapshot;
typedef struct { char dir[400]; EVP_PKEY *pub; long high; int have; edp_snapshot snap; } edp_state;
enum { EDP_SEND = 0, EDP_NO_POLICY, EDP_NOT_YET_VALID, EDP_EXPIRED, EDP_NO_HISTORY, EDP_NOT_APPROVED };
static const char *const edp_reason[] = { "send", "no-policy", "policy-not-yet-valid", "policy-expired", "ticket-history-missing", "ticket-not-approved" };

static int edp_in_list(const char *list, const char *name) {
    size_t n = strlen(name); const char *p = list;
    while (*p) { const char *e = strchr(p, ','); size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == n && !strncasecmp(p, name, n)) return 1;
        if (!e) break;
        p = e + 1; }
    return 0;
}
static size_t edp_body(const edp_snapshot *s, char *out, size_t cap) {
    return (size_t)snprintf(out, cap, "version=%ld\nissued=%ld\nexpires=%ld\ngroups=%s\n", s->version, s->issued, s->expires, s->groups);
}
/* authority side: sign a snapshot and write it */
static int edp_write_signed(EVP_PKEY *key, const edp_snapshot *s, const char *file) {
    char body[700]; unsigned char sig[64]; size_t sl = sizeof sig, bl = edp_body(s, body, sizeof body);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = EVP_DigestSignInit(m, NULL, NULL, NULL, key) == 1 && EVP_DigestSign(m, sig, &sl, (unsigned char *)body, bl) == 1;
    EVP_MD_CTX_free(m); if (!ok) return 0;
    FILE *f = fopen(file, "w"); if (!f) return 0;
    fputs(body, f); fputs("sig=", f); for (size_t i = 0; i < sl; i++) fprintf(f, "%02x", sig[i]); fputc('\n', f);
    return fclose(f) == 0;
}
/* parse and verify; 1 = authentic */
static int edp_read_verified(EVP_PKEY *pub, const char *file, edp_snapshot *s) {
    char hex[200] = "", body[700]; unsigned char sig[64]; memset(s, 0, sizeof *s);
    FILE *f = fopen(file, "r"); if (!f) return 0;
    int n = fscanf(f, "version=%ld\nissued=%ld\nexpires=%ld\ngroups=%511[^\n]\nsig=%128[0-9a-f]", &s->version, &s->issued, &s->expires, s->groups, hex);
    fclose(f); if (n != 5 || strlen(hex) != 128) return 0;
    for (int i = 0; i < 64; i++) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); sig[i] = (unsigned char)v; }
    size_t bl = edp_body(s, body, sizeof body);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit(m, NULL, NULL, NULL, pub) == 1 && EVP_DigestVerify(m, sig, 64, (unsigned char *)body, bl) == 1;
    EVP_MD_CTX_free(m); return ok;
}
static int edp_put(const char *dir, const char *name, const char *src_or_null, long val) {   /* atomic replace */
    char tmp[512], dst[512]; snprintf(tmp, sizeof tmp, "%s/%s.tmp", dir, name); snprintf(dst, sizeof dst, "%s/%s", dir, name);
    FILE *o = fopen(tmp, "w"); if (!o) return 0;
    if (src_or_null) { FILE *i = fopen(src_or_null, "r"); if (!i) { fclose(o); return 0; }
        char b[1024]; size_t n; while ((n = fread(b, 1, sizeof b, i)) > 0) fwrite(b, 1, n, o); fclose(i); }
    else fprintf(o, "%ld\n", val);
    fflush(o); fsync(fileno(o)); if (fclose(o)) return 0;
    return rename(tmp, dst) == 0;
}
/* Load persisted state. A stored snapshot that fails verification, or is older than the highest accepted version,
 * is ignored (the client then has no policy and sends no early data). 0 only if the pinned key is unreadable. */
static int edp_load(edp_state *st, const char *dir) {
    char fn[512]; memset(st, 0, sizeof *st); snprintf(st->dir, sizeof st->dir, "%s", dir);
    snprintf(fn, sizeof fn, "%s/authority.pub", dir); FILE *f = fopen(fn, "r"); if (!f) return 0;
    st->pub = PEM_read_PUBKEY(f, NULL, NULL, NULL); fclose(f); if (!st->pub) return 0;
    snprintf(fn, sizeof fn, "%s/policy.high", dir); f = fopen(fn, "r");
    if (f) { if (fscanf(f, "%ld", &st->high) != 1) st->high = 0; fclose(f); }
    snprintf(fn, sizeof fn, "%s/policy.snap", dir);
    st->have = edp_read_verified(st->pub, fn, &st->snap) && st->snap.version >= st->high;
    return 1;
}
/* Accept a new snapshot: authentic, and not older than anything accepted before. Returns NULL on success, else the reason. */
static const char *edp_accept(edp_state *st, const char *file) {
    edp_snapshot n;
    if (!edp_read_verified(st->pub, file, &n)) return "bad-signature-or-format";
    if (n.version < st->high) return "older-than-highest-accepted-version";
    if (st->have && n.version == st->snap.version && n.expires < st->snap.expires) return "same-version-earlier-expiry";
    if (n.expires <= n.issued) return "empty-validity";
    if (!edp_put(st->dir, "policy.high", NULL, n.version)) return "cannot-persist-version";   /* version first: a crash here fails closed */
    if (!edp_put(st->dir, "policy.snap", file, 0)) return "cannot-persist-snapshot";
    st->snap = n; st->have = 1; st->high = n.version; return NULL;
}
/* margin: seconds the client's clock may run slow relative to the authority; the client stops that much early. */
static int edp_policy_state(const edp_state *st, long now, long margin) {
    if (!st->have) return EDP_NO_POLICY;
    if (now < st->snap.issued) return EDP_NOT_YET_VALID;
    if (now >= st->snap.expires - margin) return EDP_EXPIRED;
    return EDP_SEND;
}
static int edp_history_ok(const edp_state *st, const char *history) {
    char b[256]; snprintf(b, sizeof b, "%s", history);
    for (char *t = strtok(b, ","); t; t = strtok(NULL, ",")) if (edp_in_list(st->snap.groups, t)) return 1;
    return 0;
}
/* The decision taken before SSL_write_early_data. */
static int edp_may_send_early(const edp_state *st, long now, long margin, const char *ticket_history) {
    int p = edp_policy_state(st, now, margin); if (p != EDP_SEND) return p;
    if (!ticket_history || !*ticket_history) return EDP_NO_HISTORY;
    return edp_history_ok(st, ticket_history) ? EDP_SEND : EDP_NOT_APPROVED;
}
/* After an authenticated handshake: may a deferred request be released on this connection? */
static int edp_may_release(const edp_state *st, long now, long margin, const char *session_history) {
    return edp_may_send_early(st, now, margin, session_history);
}
#endif
