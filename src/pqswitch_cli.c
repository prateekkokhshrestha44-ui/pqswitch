/*
 * pqswitch: find RSA keys and certificates and switch them to post-quantum
 * replacements, using libpqswitch and OpenSSL 3.5+.
 *
 *   pqswitch check
 *   pqswitch scan DIR
 *   pqswitch migrate DIR [--sig ml-dsa|slh-dsa] [--dry-run]
 *   pqswitch rollback DIR
 *   pqswitch keygen kem|ml-dsa|slh-dsa -o FILE [--pub FILE]
 *   pqswitch seal  -k PUBKEY -i IN -o OUT [--aad TEXT]
 *   pqswitch open  -k PRIVKEY -i IN -o OUT [--aad TEXT]
 *   pqswitch sign   -k PRIVKEY -i IN -o SIG
 *   pqswitch verify -k PUBKEY  -i IN -s SIG
 *   pqswitch license status|install FILE|remove
 *
 * migrate (without --dry-run) needs a licence when the command is built with
 * the vendor's licence key; see license.h.
 *
 * migrate never changes or deletes the RSA files. It writes new files next to
 * them and records every file it wrote in DIR/.pqswitch/manifest, which
 * rollback uses to remove exactly those files.
 */
#if defined(__linux__)
#define _GNU_SOURCE /* memmem */
#endif
#include "pqswitch.h"
#include "license.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#define MANIFEST_DIR  ".pqswitch"
#define MANIFEST_FILE ".pqswitch/manifest"
#define MAX_FILE_SIZE (16 * 1024 * 1024)

static void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));

static void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("pqswitch: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void require_support(void)
{
    if (!pqs_supported())
        die("%s (found %s)", pqs_strerror(PQS_ERR_UNSUPPORTED),
            OpenSSL_version(OPENSSL_VERSION));
}

/* ------------------------------------------------------------------ */
/* File helpers                                                        */
/* ------------------------------------------------------------------ */

static unsigned char *read_file(const char *path, size_t *len)
{
    FILE *fp = fopen(path, "rb");
    unsigned char *buf;
    long n = -1;

    if (fp == NULL)
        die("cannot open %s: %s", path, strerror(errno));
    if (fseek(fp, 0, SEEK_END) != 0 || (n = ftell(fp)) < 0 || n > MAX_FILE_SIZE
        || fseek(fp, 0, SEEK_SET) != 0)
        die("cannot read %s (missing, unreadable or larger than 16 MB)", path);
    if ((buf = malloc((size_t)n + 1)) == NULL)
        die("out of memory");
    if (fread(buf, 1, (size_t)n, fp) != (size_t)n)
        die("cannot read %s", path);
    fclose(fp);
    *len = (size_t)n;
    return buf;
}

/* Create a new file; refuse to overwrite. Private material gets mode 0600. */
static FILE *create_file(const char *path, int secret)
{
    int fd;
    FILE *fp;

    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, secret ? 0600 : 0644);
    if (fd < 0)
        die("cannot create %s: %s", path, strerror(errno));
    if ((fp = fdopen(fd, "wb")) == NULL)
        die("cannot open %s", path);
    return fp;
}

static void write_file(const char *path, const unsigned char *buf, size_t len, int secret)
{
    FILE *fp = create_file(path, secret);
    if (fwrite(buf, 1, len, fp) != len || fclose(fp) != 0)
        die("cannot write %s", path);
}

static int file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

/* ------------------------------------------------------------------ */
/* Key loading                                                         */
/* ------------------------------------------------------------------ */

/* Loads a pq-switch KEM key (armored) or a standard PEM key (ML-DSA, SLH-DSA). */
static EVP_PKEY *load_key(const char *path, int want_private)
{
    FILE *fp = fopen(path, "r");
    EVP_PKEY *key = NULL;
    int is_priv = 0;

    if (fp == NULL)
        die("cannot open %s: %s", path, strerror(errno));
    if (pqs_kem_read_pem(fp, &key, &is_priv) == PQS_OK) {
        fclose(fp);
        if (want_private && !is_priv)
            die("%s is a public key; a private key is needed", path);
        return key;
    }
    rewind(fp);
    key = want_private ? PEM_read_PrivateKey(fp, NULL, NULL, NULL)
                       : PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    if (key == NULL && !want_private) {
        rewind(fp);
        key = PEM_read_PrivateKey(fp, NULL, NULL, NULL); /* a private key also verifies */
    }
    fclose(fp);
    if (key == NULL)
        die("cannot read a key from %s", path);
    return key;
}

/* ------------------------------------------------------------------ */
/* Scanning for RSA material                                           */
/* ------------------------------------------------------------------ */

typedef enum { RSA_NONE, RSA_PRIVATE_KEY, RSA_PUBLIC_KEY, RSA_CERT } rsa_kind;

static const char *kind_name(rsa_kind k)
{
    switch (k) {
    case RSA_PRIVATE_KEY: return "rsa-private-key";
    case RSA_PUBLIC_KEY:  return "rsa-public-key";
    case RSA_CERT:        return "rsa-certificate";
    default:              return "none";
    }
}

/* Classifies a file by parsing it. Passphrase-protected keys are reported as
 * private keys without being decrypted. */
static rsa_kind classify(const char *path, int *bits, X509 **cert_out, EVP_PKEY **key_out)
{
    size_t len;
    unsigned char *buf;
    BIO *bio;
    rsa_kind kind = RSA_NONE;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;

    *bits = 0;
    buf = read_file(path, &len);
    if (len == 0 || memmem(buf, len, "-----BEGIN ", 11) == NULL) {
        free(buf);
        return RSA_NONE;
    }
    bio = BIO_new_mem_buf(buf, (int)len);

    if ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
        EVP_PKEY *pk = X509_get0_pubkey(cert);
        if (pk != NULL && EVP_PKEY_is_a(pk, "RSA")) {
            kind = RSA_CERT;
            *bits = EVP_PKEY_get_bits(pk);
        }
        goto done;
    }
    (void)BIO_reset(bio);
    /* Empty passphrase callback: an encrypted key fails to load instead of prompting. */
    if ((key = PEM_read_bio_PrivateKey(bio, NULL, NULL, (void *)"")) != NULL) {
        if (EVP_PKEY_is_a(key, "RSA")) {
            kind = RSA_PRIVATE_KEY;
            *bits = EVP_PKEY_get_bits(key);
        }
        goto done;
    }
    if (memmem(buf, len, "-----BEGIN RSA PRIVATE KEY-----", 31) != NULL
        || memmem(buf, len, "-----BEGIN ENCRYPTED PRIVATE KEY-----", 37) != NULL) {
        kind = RSA_PRIVATE_KEY; /* encrypted: type assumed from the label */
        goto done;
    }
    (void)BIO_reset(bio);
    if ((key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL)) != NULL) {
        if (EVP_PKEY_is_a(key, "RSA")) {
            kind = RSA_PUBLIC_KEY;
            *bits = EVP_PKEY_get_bits(key);
        }
    } else if (memmem(buf, len, "-----BEGIN RSA PUBLIC KEY-----", 30) != NULL) {
        kind = RSA_PUBLIC_KEY; /* PKCS#1 public key: type taken from the label */
    }
done:
    ERR_clear_error();
    BIO_free(bio);
    free(buf);
    if (cert_out != NULL && kind == RSA_CERT)
        *cert_out = cert;
    else
        X509_free(cert);
    if (key_out != NULL && kind == RSA_PRIVATE_KEY)
        *key_out = key;
    else
        EVP_PKEY_free(key);
    return kind;
}

typedef void (*found_fn)(const char *path, rsa_kind kind, int bits, void *arg);

static int is_generated(const char *name)
{
    return strstr(name, ".pq-") != NULL || strstr(name, ".pq.csr") != NULL;
}

/* Recursive walk. Skips hidden folders (.git, .pqswitch), does not follow
 * symbolic links, and ignores files pqswitch wrote itself. */
static void walk_dir(const char *dir, int depth, found_fn fn, void *arg)
{
    DIR *d;
    struct dirent *e;
    char path[4096];
    struct stat st;

    if (depth > 32 || (d = opendir(dir)) == NULL) {
        if (depth == 0)
            die("cannot scan %s: %s", dir, strerror(errno));
        return;
    }
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue; /* ".", "..", and hidden entries */
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= sizeof(path))
            continue;
        if (lstat(path, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            walk_dir(path, depth + 1, fn, arg);
        } else if (S_ISREG(st.st_mode) && st.st_size <= MAX_FILE_SIZE
                   && !is_generated(e->d_name)) {
            int bits;
            rsa_kind kind = classify(path, &bits, NULL, NULL);
            if (kind != RSA_NONE)
                fn(path, kind, bits, arg);
        }
    }
    closedir(d);
}

static void walk(const char *dir, found_fn fn, void *arg)
{
    walk_dir(dir, 0, fn, arg);
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */
/* ------------------------------------------------------------------ */

static int cmd_check(void)
{
    static const char *algs[] = { "X25519MLKEM768", "ML-KEM-768", "ML-DSA-65",
                                  "SLH-DSA-SHA2-128s", "LMS" };
    size_t i;

    printf("libpqswitch %s\n", pqs_version());
    printf("OpenSSL     %s\n", OpenSSL_version(OPENSSL_VERSION));
    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(NULL, algs[i], NULL);
        printf("  %-18s %s\n", algs[i], km != NULL ? "available" : "missing");
        EVP_KEYMGMT_free(km);
    }
    ERR_clear_error();
    if (!pqs_supported()) {
        printf("Not ready: %s\n", pqs_strerror(PQS_ERR_UNSUPPORTED));
        return 1;
    }
    printf("Ready.\n");
    return 0;
}

static void print_found(const char *path, rsa_kind kind, int bits, void *arg)
{
    int *count = arg;
    if (bits > 0)
        printf("%-16s %5d  %s\n", kind_name(kind), bits, path);
    else
        printf("%-16s     ?  %s (size unknown: encrypted or PKCS#1)\n", kind_name(kind), path);
    (*count)++;
}

static int cmd_scan(const char *dir)
{
    int count = 0;
    printf("%-16s %5s  %s\n", "TYPE", "BITS", "PATH");
    walk(dir, print_found, &count);
    printf("%d RSA item(s) found.\n", count);
    return 0;
}

struct migrate_ctx {
    const char *dir;
    pqs_sig_alg sig;
    int dry_run;
    FILE *manifest;
    int migrated, skipped;
};

static void record(struct migrate_ctx *m, const char *path)
{
    fprintf(m->manifest, "%s\n", path);
    fflush(m->manifest);
}

static char *derived_path(const char *path, const char *suffix)
{
    size_t n = strlen(path);
    const char *dot = strrchr(path, '.');
    const char *slash = strrchr(path, '/');
    size_t stem = (dot != NULL && (slash == NULL || dot > slash)) ? (size_t)(dot - path) : n;
    char *out = malloc(stem + strlen(suffix) + 1);

    if (out == NULL)
        die("out of memory");
    memcpy(out, path, stem);
    strcpy(out + stem, suffix);
    return out;
}

static void write_sig_key(struct migrate_ctx *m, const char *path, EVP_PKEY *key)
{
    FILE *fp = create_file(path, 1);
    if (!PEM_write_PrivateKey(fp, key, NULL, NULL, 0, NULL, NULL) || fclose(fp) != 0)
        die("cannot write %s", path);
    record(m, path);
}

static void write_csr(struct migrate_ctx *m, const char *path, X509 *rsa_cert, EVP_PKEY *key)
{
    X509_REQ *req = X509_REQ_new();
    FILE *fp;

    if (req == NULL || !X509_REQ_set_version(req, X509_REQ_VERSION_1)
        || !X509_REQ_set_subject_name(req, X509_get_subject_name(rsa_cert))
        || !X509_REQ_set_pubkey(req, key)
        || X509_REQ_sign(req, key, NULL) <= 0)
        die("cannot build a certificate request for %s", path);
    fp = create_file(path, 0);
    if (!PEM_write_X509_REQ(fp, req) || fclose(fp) != 0)
        die("cannot write %s", path);
    X509_REQ_free(req);
    record(m, path);
}

static void migrate_one(const char *path, rsa_kind kind, int bits, void *arg)
{
    struct migrate_ctx *m = arg;
    const char *sig_suffix = m->sig == PQS_SIG_SLH_DSA_SHA2_128S ? ".pq-slhdsa.key" : ".pq-mldsa.key";
    char *sig_path = derived_path(path, sig_suffix);
    char *kem_path = derived_path(path, ".pq-kem.key");
    char *kem_pub_path = derived_path(path, ".pq-kem.pub");
    char *csr_path = derived_path(path, ".pq.csr");
    (void)bits;

    if (kind == RSA_PUBLIC_KEY) {
        printf("skip     %s (public key only; replace it with the owner's new public key)\n", path);
        m->skipped++;
        goto end;
    }
    if (file_exists(sig_path) || (kind == RSA_PRIVATE_KEY && file_exists(kem_path))
        || (kind == RSA_CERT && file_exists(csr_path))) {
        printf("skip     %s (already migrated)\n", path);
        m->skipped++;
        goto end;
    }

    if (kind == RSA_PRIVATE_KEY) {
        printf("%s %s\n  -> %s (signing)\n  -> %s + %s (encryption)\n",
               m->dry_run ? "would    " : "migrate  ", path, sig_path, kem_path, kem_pub_path);
        if (!m->dry_run) {
            EVP_PKEY *sig = NULL, *kem = NULL;
            FILE *fp;
            if (pqs_sig_keygen(m->sig, &sig) != PQS_OK || pqs_kem_keygen(&kem) != PQS_OK)
                die("key generation failed");
            write_sig_key(m, sig_path, sig);
            fp = create_file(kem_path, 1);
            if (pqs_kem_write_private_pem(fp, kem) != PQS_OK || fclose(fp) != 0)
                die("cannot write %s", kem_path);
            record(m, kem_path);
            fp = create_file(kem_pub_path, 0);
            if (pqs_kem_write_public_pem(fp, kem) != PQS_OK || fclose(fp) != 0)
                die("cannot write %s", kem_pub_path);
            record(m, kem_pub_path);
            EVP_PKEY_free(sig);
            EVP_PKEY_free(kem);
        }
    } else if (kind == RSA_CERT) {
        printf("%s %s\n  -> %s (new signing key)\n  -> %s (request for your CA, same subject)\n",
               m->dry_run ? "would    " : "migrate  ", path, sig_path, csr_path);
        if (!m->dry_run) {
            X509 *cert = NULL;
            EVP_PKEY *sig = NULL;
            int b;
            if (classify(path, &b, &cert, NULL) != RSA_CERT || cert == NULL)
                die("cannot re-read %s", path);
            if (pqs_sig_keygen(m->sig, &sig) != PQS_OK)
                die("key generation failed");
            write_sig_key(m, sig_path, sig);
            write_csr(m, csr_path, cert, sig);
            EVP_PKEY_free(sig);
            X509_free(cert);
        }
    }
    m->migrated++;
end:
    free(sig_path);
    free(kem_path);
    free(kem_pub_path);
    free(csr_path);
}

static const char TLS_CONF[] =
    "# OpenSSL configuration written by pqswitch.\n"
    "# Use it with: export OPENSSL_CONF=/path/to/openssl-pq.cnf\n"
    "# or copy the sections into your own openssl.cnf.\n"
    "# RSA stays in the lists as a fallback for peers that are not yet upgraded.\n"
    "openssl_conf = pqswitch_init\n"
    "\n"
    "[pqswitch_init]\n"
    "ssl_conf = pqswitch_ssl\n"
    "\n"
    "[pqswitch_ssl]\n"
    "system_default = pqswitch_tls\n"
    "\n"
    "[pqswitch_tls]\n"
    "MinProtocol = TLSv1.2\n"
    "Groups = X25519MLKEM768:X25519:secp256r1\n"
    "SignatureAlgorithms = mldsa65:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256\n";

static int cmd_migrate(const char *dir, pqs_sig_alg sig, int dry_run)
{
    struct migrate_ctx m = { dir, sig, dry_run, NULL, 0, 0 };
    char path[4096];

    require_support();
    if (!dry_run) {
        snprintf(path, sizeof(path), "%s/%s", dir, MANIFEST_DIR);
        if (mkdir(path, 0700) != 0 && errno != EEXIST)
            die("cannot create %s: %s", path, strerror(errno));
        snprintf(path, sizeof(path), "%s/%s", dir, MANIFEST_FILE);
        if ((m.manifest = fopen(path, "a")) == NULL)
            die("cannot open %s: %s", path, strerror(errno));
    } else {
        m.manifest = fopen("/dev/null", "w");
    }

    walk(dir, migrate_one, &m);

    snprintf(path, sizeof(path), "%s/openssl-pq.cnf", dir);
    if (!file_exists(path)) {
        printf("%s %s (TLS: hybrid key exchange, ML-DSA signatures, RSA fallback)\n",
               dry_run ? "would    " : "write    ", path);
        if (!dry_run) {
            write_file(path, (const unsigned char *)TLS_CONF, sizeof(TLS_CONF) - 1, 0);
            record(&m, path);
        }
    }
    fclose(m.manifest);
    printf("%d migrated, %d skipped. RSA files were not changed.%s\n", m.migrated, m.skipped,
           dry_run ? " (dry run: nothing written)" : "");
    if (!dry_run && m.migrated > 0)
        printf("Undo with: pqswitch rollback %s\n", dir);
    return 0;
}

static int cmd_rollback(const char *dir)
{
    char path[4096], line[4096];
    FILE *fp;
    int removed = 0, missing = 0;

    snprintf(path, sizeof(path), "%s/%s", dir, MANIFEST_FILE);
    if ((fp = fopen(path, "r")) == NULL) {
        printf("Nothing to roll back in %s.\n", dir);
        return 0;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '\0')
            continue;
        /* Only remove files pqswitch names; never anything else. */
        if (strstr(line, ".pq-") == NULL && strstr(line, ".pq.csr") == NULL
            && strcmp(strrchr(line, '/') ? strrchr(line, '/') + 1 : line, "openssl-pq.cnf") != 0) {
            fprintf(stderr, "pqswitch: ignoring unexpected manifest entry %s\n", line);
            continue;
        }
        if (unlink(line) == 0) {
            printf("removed  %s\n", line);
            removed++;
        } else {
            missing++;
        }
    }
    fclose(fp);
    unlink(path);
    snprintf(path, sizeof(path), "%s/%s", dir, MANIFEST_DIR);
    rmdir(path);
    printf("%d file(s) removed%s. RSA files were not touched.\n", removed,
           missing ? ", some were already gone" : "");
    return 0;
}

static int cmd_keygen(const char *type, const char *out, const char *pub_out)
{
    EVP_PKEY *key = NULL;
    FILE *fp;

    require_support();
    if (strcmp(type, "kem") == 0) {
        if (pqs_kem_keygen(&key) != PQS_OK)
            die("key generation failed");
        fp = create_file(out, 1);
        if (pqs_kem_write_private_pem(fp, key) != PQS_OK || fclose(fp) != 0)
            die("cannot write %s", out);
        if (pub_out != NULL) {
            fp = create_file(pub_out, 0);
            if (pqs_kem_write_public_pem(fp, key) != PQS_OK || fclose(fp) != 0)
                die("cannot write %s", pub_out);
        }
    } else {
        pqs_sig_alg alg = PQS_SIG_ML_DSA_65;
        if (strcmp(type, "ml-dsa") == 0)
            alg = PQS_SIG_ML_DSA_65;
        else if (strcmp(type, "slh-dsa") == 0)
            alg = PQS_SIG_SLH_DSA_SHA2_128S;
        else
            die("unknown key type %s (use kem, ml-dsa or slh-dsa)", type);
        if (pqs_sig_keygen(alg, &key) != PQS_OK)
            die("key generation failed");
        fp = create_file(out, 1);
        if (!PEM_write_PrivateKey(fp, key, NULL, NULL, 0, NULL, NULL) || fclose(fp) != 0)
            die("cannot write %s", out);
        if (pub_out != NULL) {
            fp = create_file(pub_out, 0);
            if (!PEM_write_PUBKEY(fp, key) || fclose(fp) != 0)
                die("cannot write %s", pub_out);
        }
    }
    EVP_PKEY_free(key);
    return 0;
}

static int cmd_crypt(int seal, const char *keyf, const char *in, const char *out, const char *aad)
{
    EVP_PKEY *key;
    unsigned char *data, *res = NULL;
    size_t len, reslen = 0;
    size_t aadlen = aad ? strlen(aad) : 0;
    int r;

    require_support();
    key = load_key(keyf, !seal);
    data = read_file(in, &len);
    r = seal ? pqs_seal(key, (const unsigned char *)aad, aadlen, data, len, &res, &reslen)
             : pqs_open(key, (const unsigned char *)aad, aadlen, data, len, &res, &reslen);
    if (r != PQS_OK)
        die("%s failed: %s", seal ? "seal" : "open", pqs_strerror(r));
    write_file(out, res, reslen, !seal);
    OPENSSL_clear_free(res, reslen);
    free(data);
    EVP_PKEY_free(key);
    return 0;
}

static int cmd_sign(const char *keyf, const char *in, const char *out)
{
    EVP_PKEY *key;
    unsigned char *data, *sig = NULL;
    size_t len, siglen = 0;
    int r;

    require_support();
    key = load_key(keyf, 1);
    data = read_file(in, &len);
    if ((r = pqs_sign(key, data, len, &sig, &siglen)) != PQS_OK)
        die("sign failed: %s", pqs_strerror(r));
    write_file(out, sig, siglen, 0);
    OPENSSL_free(sig);
    free(data);
    EVP_PKEY_free(key);
    return 0;
}

static int cmd_verify(const char *keyf, const char *in, const char *sigf)
{
    EVP_PKEY *key;
    unsigned char *data, *sig;
    size_t len, siglen;
    int r;

    require_support();
    key = load_key(keyf, 0);
    data = read_file(in, &len);
    sig = read_file(sigf, &siglen);
    r = pqs_verify(key, data, len, sig, siglen);
    free(data);
    free(sig);
    EVP_PKEY_free(key);
    if (r == PQS_OK) {
        printf("Signature OK\n");
        return 0;
    }
    printf("Signature INVALID\n");
    return 1;
}

static void usage(void)
{
    fputs("usage:\n"
          "  pqswitch check\n"
          "  pqswitch scan DIR\n"
          "  pqswitch migrate DIR [--sig ml-dsa|slh-dsa] [--dry-run]\n"
          "  pqswitch rollback DIR\n"
          "  pqswitch keygen kem|ml-dsa|slh-dsa -o KEYFILE [--pub PUBFILE]\n"
          "  pqswitch seal   -k PUBKEY  -i IN -o OUT [--aad TEXT]\n"
          "  pqswitch open   -k PRIVKEY -i IN -o OUT [--aad TEXT]\n"
          "  pqswitch sign   -k PRIVKEY -i IN -o SIGFILE\n"
          "  pqswitch verify -k PUBKEY  -i IN -s SIGFILE\n"
          "  pqswitch license status|install FILE [--system]|remove [--system]\n", stderr);
    exit(2);
}

/* Simple option lookup: returns the value after NAME, or NULL. */
static const char *opt(int argc, char **argv, const char *name)
{
    int i;
    for (i = 2; i < argc - 1; i++)
        if (strcmp(argv[i], name) == 0)
            return argv[i + 1];
    return NULL;
}

static int flag(int argc, char **argv, const char *name)
{
    int i;
    for (i = 2; i < argc; i++)
        if (strcmp(argv[i], name) == 0)
            return 1;
    return 0;
}

static const char *need(const char *v, const char *what)
{
    if (v == NULL) {
        fprintf(stderr, "pqswitch: missing %s\n", what);
        usage();
    }
    return v;
}

int main(int argc, char **argv)
{
    const char *cmd;

    if (argc < 2)
        usage();
    cmd = argv[1];

    if (strcmp(cmd, "check") == 0)
        return cmd_check();
    if (strcmp(cmd, "scan") == 0 && argc >= 3)
        return cmd_scan(argv[2]);
    if (strcmp(cmd, "migrate") == 0 && argc >= 3) {
        const char *s = opt(argc, argv, "--sig");
        pqs_sig_alg alg = PQS_SIG_ML_DSA_65;
        if (s != NULL && strcmp(s, "slh-dsa") == 0)
            alg = PQS_SIG_SLH_DSA_SHA2_128S;
        else if (s != NULL && strcmp(s, "ml-dsa") != 0)
            die("unknown --sig %s (use ml-dsa or slh-dsa)", s);
        if (!flag(argc, argv, "--dry-run"))
            license_require("migrate");
        return cmd_migrate(argv[2], alg, flag(argc, argv, "--dry-run"));
    }
    if (strcmp(cmd, "license") == 0 || strcmp(cmd, "licence") == 0)
        return cmd_license(argc, argv);
    if (strcmp(cmd, "rollback") == 0 && argc >= 3)
        return cmd_rollback(argv[2]);
    if (strcmp(cmd, "keygen") == 0 && argc >= 3)
        return cmd_keygen(argv[2], need(opt(argc, argv, "-o"), "-o KEYFILE"),
                          opt(argc, argv, "--pub"));
    if (strcmp(cmd, "seal") == 0 || strcmp(cmd, "open") == 0)
        return cmd_crypt(cmd[0] == 's', need(opt(argc, argv, "-k"), "-k KEY"),
                         need(opt(argc, argv, "-i"), "-i IN"),
                         need(opt(argc, argv, "-o"), "-o OUT"), opt(argc, argv, "--aad"));
    if (strcmp(cmd, "sign") == 0)
        return cmd_sign(need(opt(argc, argv, "-k"), "-k KEY"),
                        need(opt(argc, argv, "-i"), "-i IN"),
                        need(opt(argc, argv, "-o"), "-o SIGFILE"));
    if (strcmp(cmd, "verify") == 0)
        return cmd_verify(need(opt(argc, argv, "-k"), "-k KEY"),
                          need(opt(argc, argv, "-i"), "-i IN"),
                          need(opt(argc, argv, "-s"), "-s SIGFILE"));
    usage();
    return 2;
}
