/* BonfyreSchnorr — BIP340 Schnorr and BIP327 MuSig2 over secp256k1.
 *
 * Single signatures plus two-round MuSig2 ceremonies: key aggregation,
 * deterministic nonces (bound to key, counter and message so the two CLI
 * calls re-derive the same secret nonce without ever serializing it),
 * partial signing, combination, verification. Secret keys live in
 * 0600 files the owner refuses to overwrite; nothing secret touches argv.
 *
 * Cannot infer: a verified aggregate -> the funds moving. Signatures are
 * real; funding an address and broadcasting still need a chain node with
 * money, which this owner does not claim to have.
 */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_musig.h>
#include <bonfyre.h>

static secp256k1_context *CTX = NULL;

static const char *arg_get(int argc, char **argv, const char *flag) {
    for (int i = 1; i + 1 < argc; i++)
        if (!strcmp(argv[i], flag)) return argv[i + 1];
    return NULL;
}
static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("bonfyre-schnorr: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int hex_to_bytes(const char *hex, unsigned char *out, size_t nbytes) {
    size_t i;
    if (!hex || strlen(hex) != nbytes * 2) return 0;
    for (i = 0; i < nbytes; i++) {
        int a = hexval(hex[2 * i]), b = hexval(hex[2 * i + 1]);
        if (a < 0 || b < 0) return 0;
        out[i] = (unsigned char)((a << 4) | b);
    }
    return 1;
}
static void bytes_to_hex(const unsigned char *in, size_t n, char *out) {
    static const char *d = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 15];
    }
    out[2 * n] = 0;
}
static int urandom_bytes(unsigned char *out, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got = 0;
    if (!f) return 0;
    while (got < n) {
        size_t r = fread(out + got, 1, n - got, f);
        if (r == 0) {
            fclose(f);
            return 0;
        }
        got += r;
    }
    fclose(f);
    return 1;
}
/* Secret key file: 64 hex + newline, created 0600, never overwritten. */
static int key_write(const char *path, const unsigned char sk[32]) {
    char hex[66];
    int fd;
    FILE *f;
    if (!path || !*path) return 0;
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return 0;
    f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(path);
        return 0;
    }
    bytes_to_hex(sk, 32, hex);
    fprintf(f, "%s\n", hex);
    fclose(f);
    memset(hex, 0, sizeof(hex));
    return 1;
}
static int key_read(const char *path, unsigned char sk[32]) {
    char hex[128];
    FILE *f = path ? fopen(path, "r") : NULL;
    if (!f) return 0;
    if (!fgets(hex, sizeof(hex), f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    hex[strcspn(hex, "\r\n")] = 0;
    if (!hex_to_bytes(hex, sk, 32)) {
        memset(hex, 0, sizeof(hex));
        return 0;
    }
    memset(hex, 0, sizeof(hex));
    return 1;
}
/* Message: --msg HEX64, or --file PATH hashed with SHA-256. */
static int msg_resolve(int argc, char **argv, unsigned char msg[32]) {
    const char *m = arg_get(argc, argv, "--msg"), *f = arg_get(argc, argv, "--file");
    if (m && *m) return hex_to_bytes(m, msg, 32);
    if (f && *f) {
        FILE *fh = fopen(f, "rb");
        BfSha256 ctx;
        unsigned char buf[8192];
        size_t r;
        if (!fh) return 0;
        bf_sha256_init(&ctx);
        while ((r = fread(buf, 1, sizeof(buf), fh)) > 0) bf_sha256_update(&ctx, buf, r);
        fclose(fh);
        bf_sha256_final(&ctx, msg);
        return 1;
    }
    return 0;
}
/* Full (compressed, 66 hex) pubkeys for aggregation. */
#define MAX_SIGNERS 16
static int parse_pubkeys(const char *csv, secp256k1_pubkey *pks, size_t *n) {
    char work[16 * 70];
    char *tok, *save = NULL;
    size_t k = 0;
    if (!csv || !*csv || strlen(csv) >= sizeof(work)) return 0;
    snprintf(work, sizeof(work), "%s", csv);
    for (tok = strtok_r(work, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        unsigned char raw[33];
        if (k >= MAX_SIGNERS) return 0;
        if (!hex_to_bytes(tok, raw, 33)) return 0;
        if (!secp256k1_ec_pubkey_parse(CTX, &pks[k], raw, 33)) return 0;
        k++;
    }
    *n = k;
    return k >= 2;
}
/* Canonical order: insertion sort of indices by compressed bytes. */
static void sort_order(secp256k1_pubkey *pks, size_t n, size_t *order) {
    unsigned char ser[MAX_SIGNERS][33];
    size_t i, j, len;
    for (i = 0; i < n; i++) {
        len = 33;
        secp256k1_ec_pubkey_serialize(CTX, ser[i], &len, &pks[i], SECP256K1_EC_COMPRESSED);
        order[i] = i;
    }
    for (i = 1; i < n; i++) {
        size_t t = order[i];
        for (j = i; j > 0 && memcmp(ser[order[j - 1]], ser[t], 33) > 0; j--) order[j] = order[j - 1];
        order[j] = t;
    }
}
static int keyagg(const char *csv, secp256k1_xonly_pubkey *agg, secp256k1_musig_keyagg_cache *cache,
                  size_t *order) {
    secp256k1_pubkey pks[MAX_SIGNERS], sorted[MAX_SIGNERS];
    const secp256k1_pubkey *ptrs[MAX_SIGNERS];
    size_t n = 0, i;
    if (!parse_pubkeys(csv, pks, &n)) return 0;
    sort_order(pks, n, order);
    for (i = 0; i < n; i++) {
        sorted[i] = pks[order[i]];
        ptrs[i] = &sorted[i];
    }
    return secp256k1_musig_pubkey_agg(CTX, agg, cache, ptrs, n);
}
static int cmd_keygen(int argc, char **argv) {
    const char *path = arg_get(argc, argv, "--key-file");
    unsigned char sk[32];
    secp256k1_keypair kp;
    secp256k1_pubkey pk;
    unsigned char comp[33];
    size_t len = 33;
    char hex[67];
    if (!path || !*path) die("pass --key-file");
    if (!urandom_bytes(sk, 32)) die("no randomness");
    if (!secp256k1_keypair_create(CTX, &kp, sk)) {
        memset(sk, 0, sizeof(sk));
        die("bad secret (retry)");
    }
    if (!key_write(path, sk)) {
        memset(sk, 0, sizeof(sk));
        die("cannot write %s (refusing to replace a key)", path);
    }
    memset(sk, 0, sizeof(sk));
    secp256k1_keypair_pub(CTX, &pk, &kp);
    secp256k1_ec_pubkey_serialize(CTX, comp, &len, &pk, SECP256K1_EC_COMPRESSED);
    bytes_to_hex(comp, 33, hex);
    printf("{\"pubkey\":\"%s\"}\n", hex);
    return 0;
}
static int cmd_pubkey(int argc, char **argv) {
    const char *path = arg_get(argc, argv, "--key-file");
    unsigned char sk[32];
    secp256k1_keypair kp;
    secp256k1_pubkey pk;
    unsigned char comp[33];
    size_t len = 33;
    char hex[67];
    if (!key_read(path, sk)) die("cannot read --key-file");
    if (!secp256k1_keypair_create(CTX, &kp, sk)) {
        memset(sk, 0, sizeof(sk));
        die("bad secret in %s", path);
    }
    memset(sk, 0, sizeof(sk));
    secp256k1_keypair_pub(CTX, &pk, &kp);
    secp256k1_ec_pubkey_serialize(CTX, comp, &len, &pk, SECP256K1_EC_COMPRESSED);
    bytes_to_hex(comp, 33, hex);
    printf("{\"pubkey\":\"%s\"}\n", hex);
    return 0;
}
static int cmd_sign(int argc, char **argv) {
    const char *path = arg_get(argc, argv, "--key-file");
    unsigned char sk[32], msg[32], aux[32], sig[64];
    secp256k1_keypair kp;
    char hex[129];
    if (!key_read(path, sk)) die("cannot read --key-file");
    if (!msg_resolve(argc, argv, msg)) {
        memset(sk, 0, sizeof(sk));
        die("pass --msg HEX64 or --file PATH");
    }
    if (!urandom_bytes(aux, 32)) {
        memset(sk, 0, sizeof(sk));
        die("no randomness");
    }
    if (!secp256k1_keypair_create(CTX, &kp, sk)) {
        memset(sk, 0, sizeof(sk));
        die("bad secret in %s", path);
    }
    memset(sk, 0, sizeof(sk));
    if (!secp256k1_schnorrsig_sign32(CTX, sig, msg, &kp, aux)) die("sign failed");
    bytes_to_hex(sig, 64, hex);
    printf("{\"sig\":\"%s\"}\n", hex);
    return 0;
}
static int cmd_verify(int argc, char **argv) {
    const char *p = arg_get(argc, argv, "--pubkey");
    unsigned char msg[32], sig[64], raw[32];
    secp256k1_xonly_pubkey xp;
    int ok = 0;
    if (!p || !hex_to_bytes(p, raw, 32)) die("pass --pubkey XONLY64");
    if (!msg_resolve(argc, argv, msg)) die("pass --msg HEX64 or --file PATH");
    {
        const char *s = arg_get(argc, argv, "--sig");
        if (!s || !hex_to_bytes(s, sig, 64)) die("pass --sig HEX128");
    }
    if (secp256k1_xonly_pubkey_parse(CTX, &xp, raw))
        ok = secp256k1_schnorrsig_verify(CTX, sig, msg, 32, &xp);
    printf("{\"verified\":%s}\n", ok ? "true" : "false");
    return ok ? 0 : 4;
}
static int cmd_keyagg(int argc, char **argv) {
    const char *csv = arg_get(argc, argv, "--pubkeys");
    secp256k1_xonly_pubkey agg;
    secp256k1_musig_keyagg_cache cache;
    size_t order[MAX_SIGNERS], n = 0, i;
    unsigned char raw[32];
    char hex[65];
    secp256k1_pubkey pks[MAX_SIGNERS];
    if (!parse_pubkeys(csv, pks, &n)) die("pass --pubkeys CSV of 2+ compressed keys");
    if (!keyagg(csv, &agg, &cache, order)) die("aggregation failed");
    secp256k1_xonly_pubkey_serialize(CTX, raw, &agg);
    bytes_to_hex(raw, 32, hex);
    printf("{\"aggkey\":\"%s\",\"order\":[", hex);
    for (i = 0; i < n; i++) printf("%s%zu", i ? "," : "", order[i]);
    printf("]}\n");
    return 0;
}
/* Round 1: deterministic nonce bound to (key, counter, message, key set).
 * The same call in the sign step re-derives the identical secret nonce,
 * which is why the secret nonce is never written anywhere. */
static int cmd_nonce(int argc, char **argv) {
    const char *path = arg_get(argc, argv, "--key-file"), *cs = arg_get(argc, argv, "--counter");
    const char *csv = arg_get(argc, argv, "--pubkeys");
    unsigned char sk[32], msg[32];
    unsigned long long counter;
    char *end = NULL;
    secp256k1_keypair kp;
    secp256k1_xonly_pubkey agg;
    secp256k1_musig_keyagg_cache cache;
    secp256k1_musig_secnonce secnonce;
    secp256k1_musig_pubnonce pubnonce;
    unsigned char ser[66];
    size_t order[MAX_SIGNERS];
    char hex[133];
    if (!key_read(path, sk)) die("cannot read --key-file");
    if (!cs || !*cs) {
        memset(sk, 0, sizeof(sk));
        die("pass --counter N (never reuse a counter with one key)");
    }
    counter = strtoull(cs, &end, 10);
    if (!end || *end) {
        memset(sk, 0, sizeof(sk));
        die("bad --counter");
    }
    if (!msg_resolve(argc, argv, msg)) {
        memset(sk, 0, sizeof(sk));
        die("pass --msg HEX64 or --file PATH");
    }
    if (!secp256k1_keypair_create(CTX, &kp, sk)) {
        memset(sk, 0, sizeof(sk));
        die("bad secret in %s", path);
    }
    memset(sk, 0, sizeof(sk));
    if (!keyagg(csv, &agg, &cache, order)) die("bad --pubkeys");
    if (!secp256k1_musig_nonce_gen_counter(CTX, &secnonce, &pubnonce, (uint64_t)counter, &kp, msg,
                                           &cache, NULL))
        die("nonce generation failed");
    memset(&secnonce, 0, sizeof(secnonce));
    secp256k1_musig_pubnonce_serialize(CTX, ser, &pubnonce);
    bytes_to_hex(ser, 66, hex);
    printf("{\"pubnonce\":\"%s\"}\n", hex);
    return 0;
}
/* Round 2: re-derive the secret nonce, sign a partial signature. Nonces
 * arrive aligned to the caller's --pubkeys order; the owner permutes to
 * canonical order internally. */
static int cmd_msign(int argc, char **argv) {
    const char *path = arg_get(argc, argv, "--key-file"), *cs = arg_get(argc, argv, "--counter");
    const char *csv = arg_get(argc, argv, "--pubkeys"), *ncs = arg_get(argc, argv, "--nonces");
    unsigned char sk[32], msg[32];
    unsigned long long counter;
    char *end = NULL;
    secp256k1_keypair kp;
    secp256k1_xonly_pubkey agg;
    secp256k1_musig_keyagg_cache cache;
    secp256k1_musig_secnonce secnonce;
    secp256k1_musig_pubnonce pubnonce, pns[MAX_SIGNERS];
    const secp256k1_musig_pubnonce *pnps[MAX_SIGNERS];
    secp256k1_musig_aggnonce aggnonce;
    secp256k1_musig_session session;
    secp256k1_musig_partial_sig partial;
    unsigned char ser[32];
    size_t order[MAX_SIGNERS], n = 0, i;
    char hex[65];
    char work[16 * 140];
    char *tok, *save = NULL;
    secp256k1_pubkey pks[MAX_SIGNERS];
    if (!key_read(path, sk)) die("cannot read --key-file");
    if (!cs || !*cs) {
        memset(sk, 0, sizeof(sk));
        die("pass --counter N (the round-1 counter)");
    }
    counter = strtoull(cs, &end, 10);
    if (!end || *end) {
        memset(sk, 0, sizeof(sk));
        die("bad --counter");
    }
    if (!msg_resolve(argc, argv, msg)) {
        memset(sk, 0, sizeof(sk));
        die("pass --msg HEX64 or --file PATH");
    }
    if (!secp256k1_keypair_create(CTX, &kp, sk)) {
        memset(sk, 0, sizeof(sk));
        die("bad secret in %s", path);
    }
    memset(sk, 0, sizeof(sk));
    if (!parse_pubkeys(csv, pks, &n)) die("bad --pubkeys");
    if (!keyagg(csv, &agg, &cache, order)) die("aggregation failed");
    if (!ncs || !*ncs || strlen(ncs) >= sizeof(work)) die("pass --nonces CSV (round-1 outputs)");
    snprintf(work, sizeof(work), "%s", ncs);
    {
        unsigned char raw[66];
        size_t k = 0;
        secp256k1_musig_pubnonce given[MAX_SIGNERS];
        for (tok = strtok_r(work, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            if (k >= n) die("more nonces than pubkeys");
            if (!hex_to_bytes(tok, raw, 66)) die("bad nonce hex");
            if (!secp256k1_musig_pubnonce_parse(CTX, &given[k], raw)) die("bad nonce %zu", k);
            k++;
        }
        if (k != n) die("need one nonce per pubkey");
        for (i = 0; i < n; i++) {
            pns[i] = given[order[i]];
            pnps[i] = &pns[i];
        }
    }
    if (!secp256k1_musig_nonce_gen_counter(CTX, &secnonce, &pubnonce, (uint64_t)counter, &kp, msg,
                                           &cache, NULL))
        die("nonce re-derivation failed");
    if (!secp256k1_musig_nonce_agg(CTX, &aggnonce, pnps, n)) {
        memset(&secnonce, 0, sizeof(secnonce));
        die("nonce aggregation failed");
    }
    if (!secp256k1_musig_nonce_process(CTX, &session, &aggnonce, msg, &cache)) {
        memset(&secnonce, 0, sizeof(secnonce));
        die("session failed");
    }
    if (!secp256k1_musig_partial_sign(CTX, &partial, &secnonce, &kp, &cache, &session)) {
        memset(&secnonce, 0, sizeof(secnonce));
        die("partial sign failed");
    }
    memset(&secnonce, 0, sizeof(secnonce));
    secp256k1_musig_partial_sig_serialize(CTX, ser, &partial);
    bytes_to_hex(ser, 32, hex);
    printf("{\"partial\":\"%s\"}\n", hex);
    return 0;
}
/* Combine partials into one BIP340 signature over the aggregate key. */
static int cmd_combine(int argc, char **argv) {
    const char *csv = arg_get(argc, argv, "--pubkeys"), *ncs = arg_get(argc, argv, "--nonces");
    const char *pcs = arg_get(argc, argv, "--partials");
    unsigned char msg[32];
    secp256k1_xonly_pubkey agg;
    secp256k1_musig_keyagg_cache cache;
    secp256k1_musig_pubnonce pns[MAX_SIGNERS];
    const secp256k1_musig_pubnonce *pnps[MAX_SIGNERS];
    secp256k1_musig_aggnonce aggnonce;
    secp256k1_musig_session session;
    secp256k1_musig_partial_sig ps[MAX_SIGNERS];
    const secp256k1_musig_partial_sig *psps[MAX_SIGNERS];
    unsigned char sig[64];
    size_t order[MAX_SIGNERS], n = 0, i;
    char hex[129];
    char work[16 * 140];
    char *tok, *save = NULL;
    secp256k1_pubkey pks[MAX_SIGNERS];
    if (!msg_resolve(argc, argv, msg)) die("pass --msg HEX64 or --file PATH");
    if (!parse_pubkeys(csv, pks, &n)) die("bad --pubkeys");
    if (!keyagg(csv, &agg, &cache, order)) die("aggregation failed");
    if (!ncs || !*ncs || strlen(ncs) >= sizeof(work)) die("pass --nonces CSV");
    snprintf(work, sizeof(work), "%s", ncs);
    {
        unsigned char raw[66];
        size_t k = 0;
        secp256k1_musig_pubnonce given[MAX_SIGNERS];
        for (tok = strtok_r(work, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            if (k >= n) die("more nonces than pubkeys");
            if (!hex_to_bytes(tok, raw, 66)) die("bad nonce hex");
            if (!secp256k1_musig_pubnonce_parse(CTX, &given[k], raw)) die("bad nonce %zu", k);
            k++;
        }
        if (k != n) die("need one nonce per pubkey");
        for (i = 0; i < n; i++) {
            pns[i] = given[order[i]];
            pnps[i] = &pns[i];
        }
    }
    if (!pcs || !*pcs || strlen(pcs) >= sizeof(work)) die("pass --partials CSV");
    snprintf(work, sizeof(work), "%s", pcs);
    {
        unsigned char raw[32];
        size_t k = 0;
        for (tok = strtok_r(work, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            if (k >= n) die("more partials than pubkeys");
            if (!hex_to_bytes(tok, raw, 32)) die("bad partial hex");
            if (!secp256k1_musig_partial_sig_parse(CTX, &ps[k], raw)) die("bad partial %zu", k);
            psps[k] = &ps[k];
            k++;
        }
        if (k != n) die("need one partial per pubkey");
    }
    if (!secp256k1_musig_nonce_agg(CTX, &aggnonce, pnps, n)) die("nonce aggregation failed");
    if (!secp256k1_musig_nonce_process(CTX, &session, &aggnonce, msg, &cache)) die("session failed");
    if (!secp256k1_musig_partial_sig_agg(CTX, sig, &session, psps, n)) die("combination failed");
    bytes_to_hex(sig, 64, hex);
    printf("{\"sig\":\"%s\"}\n", hex);
    return 0;
}
static void usage(void) {
    fputs("bonfyre-schnorr — BIP340 Schnorr and BIP327 MuSig2\n\n"
          "  keygen --key-file F\n"
          "  pubkey --key-file F\n"
          "  sign --key-file F (--msg HEX64 | --file PATH)\n"
          "  verify --pubkey XONLY64 (--msg HEX64 | --file PATH) --sig HEX128\n"
          "  musig-keyagg --pubkeys CSV\n"
          "  musig-nonce --key-file F --counter N (--msg HEX64 | --file PATH) --pubkeys CSV\n"
          "  musig-sign --key-file F --counter N (--msg HEX64 | --file PATH) --pubkeys CSV --nonces CSV\n"
          "  musig-combine (--msg HEX64 | --file PATH) --pubkeys CSV --nonces CSV --partials CSV\n\n"
          "Nonces and partials align to the given --pubkeys order; the owner\n"
          "sorts to canonical order internally. Never reuse a counter with one key.\n",
        stderr);
}
int main(int argc, char **argv) {
    int rc;
    CTX = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (!CTX) {
        fputs("bonfyre-schnorr: no context\n", stderr);
        return 1;
    }
    if (argc < 2) {
        usage();
        rc = 2;
    } else if (!strcmp(argv[1], "keygen")) rc = cmd_keygen(argc, argv);
    else if (!strcmp(argv[1], "pubkey")) rc = cmd_pubkey(argc, argv);
    else if (!strcmp(argv[1], "sign")) rc = cmd_sign(argc, argv);
    else if (!strcmp(argv[1], "verify")) rc = cmd_verify(argc, argv);
    else if (!strcmp(argv[1], "musig-keyagg")) rc = cmd_keyagg(argc, argv);
    else if (!strcmp(argv[1], "musig-nonce")) rc = cmd_nonce(argc, argv);
    else if (!strcmp(argv[1], "musig-sign")) rc = cmd_msign(argc, argv);
    else if (!strcmp(argv[1], "musig-combine")) rc = cmd_combine(argc, argv);
    else {
        usage();
        rc = 2;
    }
    secp256k1_context_destroy(CTX);
    return rc;
}
