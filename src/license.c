#if defined(__linux__)
#define _GNU_SOURCE /* localtime_r */
#endif
#include "license.h"
#include "pqswitch.h"
#include "vendor_key.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#define BEGIN_LINE "-----BEGIN PQSWITCH LICENSE-----\n"
#define SIG_LINE   "-----SIGNATURE-----\n"
#define END_LINE   "-----END PQSWITCH LICENSE-----"
#define SYSTEM_LICENSE "/etc/pqswitch/license"
#define MAX_LICENSE 16384

#define BUY_TEXT \
    "  Plans and how to pay: https://github.com/prateekkokhshrestha44-ui/pqswitch/blob/main/docs/customer/support.md\n" \
    "  Email: prateekkokhshrestha@gmail.com\n" \
    "  Then install the licence file you receive: pqswitch license install FILE\n"

const char *license_strerror(int r)
{
    switch (r) {
    case LIC_OK:         return "valid";
    case LIC_NONE:       return "no licence installed";
    case LIC_BAD_FORMAT: return "not a pq-switch licence file, or it was changed";
    case LIC_BAD_SIG:    return "signature check failed: the licence was changed or was not issued for pq-switch";
    case LIC_EXPIRED:    return "licence has expired";
    case LIC_NO_VENDOR:  return "this build has no licence key built in, so licences are not checked";
    case LIC_IO:         return "cannot read the licence file";
    default:             return "unknown licence error";
    }
}

/* The vendor public key: built in, or in test builds from $PQSWITCH_VENDOR_PUBKEY_FILE. */
static EVP_PKEY *vendor_key(void)
{
    BIO *bio = NULL;
    EVP_PKEY *key = NULL;
#ifdef PQS_LICENSE_TESTING
    /* Test builds ignore the built-in key: licence checks are on only when a
     * test gives a key, so the other end-to-end tests run unlicensed. */
    const char *f = getenv("PQSWITCH_VENDOR_PUBKEY_FILE");
    if (f != NULL && *f != '\0')
        bio = BIO_new_file(f, "r");
#else
    if (PQS_VENDOR_PUBKEY[0] != '\0')
        bio = BIO_new_mem_buf(PQS_VENDOR_PUBKEY, -1);
#endif
    if (bio == NULL)
        return NULL;
    key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    ERR_clear_error();
    return key;
}

int license_enabled(void)
{
    EVP_PKEY *k = vendor_key();
    int on = k != NULL;
    EVP_PKEY_free(k);
    return on;
}

static void today(char buf[11])
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, 11, "%Y-%m-%d", &tm);
}

static int valid_date(const char *s)
{
    int i;
    if (strlen(s) != 10 || s[4] != '-' || s[7] != '-')
        return 0;
    for (i = 0; i < 10; i++)
        if (i != 4 && i != 7 && (s[i] < '0' || s[i] > '9'))
            return 0;
    return 1;
}

static void set_field(char *dst, const char *val, size_t len)
{
    if (len >= LIC_FIELD_MAX)
        len = LIC_FIELD_MAX - 1;
    memcpy(dst, val, len);
    dst[len] = '\0';
}

/* Parses "key: value" lines of the signed body. */
static int parse_body(const char *body, size_t len, struct license *lic)
{
    const char *p = body, *end = body + len;
    int product_ok = 0;

    memset(lic, 0, sizeof(*lic));
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *colon, *v;
        size_t klen, vlen;
        if (nl == NULL)
            return LIC_BAD_FORMAT;
        colon = memchr(p, ':', (size_t)(nl - p));
        if (colon == NULL)
            return LIC_BAD_FORMAT;
        klen = (size_t)(colon - p);
        v = colon + 1;
        while (v < nl && *v == ' ')
            v++;
        vlen = (size_t)(nl - v);
#define KEY(name) (klen == sizeof(name) - 1 && memcmp(p, name, klen) == 0)
        if (KEY("product"))
            product_ok = vlen == 9 && memcmp(v, "pq-switch", 9) == 0;
        else if (KEY("id"))       set_field(lic->id, v, vlen);
        else if (KEY("licensee")) set_field(lic->licensee, v, vlen);
        else if (KEY("email"))    set_field(lic->email, v, vlen);
        else if (KEY("plan"))     set_field(lic->plan, v, vlen);
        else if (KEY("issued"))   set_field(lic->issued, v, vlen);
        else if (KEY("expires"))  set_field(lic->expires, v, vlen);
#undef KEY
        p = nl + 1;
    }
    if (!product_ok || lic->id[0] == '\0' || lic->licensee[0] == '\0'
        || lic->plan[0] == '\0' || !valid_date(lic->expires))
        return LIC_BAD_FORMAT;
    return LIC_OK;
}

static int b64_decode(const char *in, size_t inlen, unsigned char **out, size_t *outlen)
{
    char *clean = malloc(inlen + 1);
    size_t n = 0, i;
    int r, pad = 0;

    if (clean == NULL)
        return 0;
    for (i = 0; i < inlen; i++)
        if (in[i] != '\n' && in[i] != '\r' && in[i] != ' ')
            clean[n++] = in[i];
    if (n == 0 || n % 4 != 0) {
        free(clean);
        return 0;
    }
    if (clean[n - 1] == '=') pad++;
    if (clean[n - 2] == '=') pad++;
    *out = malloc(n / 4 * 3);
    if (*out == NULL) {
        free(clean);
        return 0;
    }
    r = EVP_DecodeBlock(*out, (unsigned char *)clean, (int)n);
    free(clean);
    if (r < 0) {
        free(*out);
        return 0;
    }
    *outlen = (size_t)r - (size_t)pad;
    return 1;
}

static int check_text(const char *text, size_t len, struct license *lic)
{
    const char *body, *sig, *end;
    unsigned char *sigbin = NULL;
    size_t siglen = 0;
    EVP_PKEY *key;
    int r;
    char now[11];

    if (len < sizeof(BEGIN_LINE) || memcmp(text, BEGIN_LINE, sizeof(BEGIN_LINE) - 1) != 0)
        return LIC_BAD_FORMAT;
    body = text + sizeof(BEGIN_LINE) - 1;
    sig = strstr(body, SIG_LINE);
    if (sig == NULL)
        return LIC_BAD_FORMAT;
    end = strstr(sig, END_LINE);
    if (end == NULL)
        return LIC_BAD_FORMAT;
    if ((r = parse_body(body, (size_t)(sig - body), lic)) != LIC_OK)
        return r;

    if ((key = vendor_key()) == NULL)
        return LIC_NO_VENDOR;
    sig += sizeof(SIG_LINE) - 1;
    if (!b64_decode(sig, (size_t)(end - sig), &sigbin, &siglen)) {
        EVP_PKEY_free(key);
        return LIC_BAD_FORMAT;
    }
    r = pqs_verify(key, (const unsigned char *)body, (size_t)(sig - (sizeof(SIG_LINE) - 1) - body),
                   sigbin, siglen);
    free(sigbin);
    EVP_PKEY_free(key);
    ERR_clear_error();
    if (r != PQS_OK)
        return LIC_BAD_SIG;

    today(now);
    if (strcmp(lic->expires, now) < 0)
        return LIC_EXPIRED;
    return LIC_OK;
}

int license_check_file(const char *path, struct license *lic)
{
    FILE *fp = fopen(path, "rb");
    char *buf;
    size_t n;
    int r;

    if (fp == NULL)
        return errno == ENOENT ? LIC_NONE : LIC_IO;
    if ((buf = malloc(MAX_LICENSE + 1)) == NULL) {
        fclose(fp);
        return LIC_IO;
    }
    n = fread(buf, 1, MAX_LICENSE, fp);
    fclose(fp);
    buf[n] = '\0';
    if (strlen(buf) != n) {
        free(buf);
        return LIC_BAD_FORMAT;
    }
    r = check_text(buf, n, lic);
    free(buf);
    return r;
}

int license_user_path(char *buf, size_t len)
{
    const char *xdg = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    if (xdg != NULL && *xdg != '\0')
        return snprintf(buf, len, "%s/pqswitch/license", xdg) < (int)len;
    if (home != NULL && *home != '\0')
        return snprintf(buf, len, "%s/.config/pqswitch/license", home) < (int)len;
    return 0;
}

/* Search order: $PQSWITCH_LICENSE, the user's licence, then /etc/pqswitch/license. */
int license_find(struct license *lic, char *path_out, size_t path_len)
{
    char user[4096];
    const char *cands[3];
    int n = 0, i, first_err = LIC_NONE;
    const char *env = getenv("PQSWITCH_LICENSE");

    if (env != NULL && *env != '\0')
        cands[n++] = env;
    if (license_user_path(user, sizeof(user)))
        cands[n++] = user;
    cands[n++] = SYSTEM_LICENSE;

    for (i = 0; i < n; i++) {
        int r = license_check_file(cands[i], lic);
        if (r == LIC_NONE)
            continue;
        if (path_out != NULL)
            snprintf(path_out, path_len, "%s", cands[i]);
        if (r == LIC_OK)
            return LIC_OK;
        if (first_err == LIC_NONE)
            first_err = r;
    }
    return first_err;
}

static void print_license(const struct license *lic)
{
    printf("  licensee  %s\n", lic->licensee);
    if (lic->email[0])
        printf("  email     %s\n", lic->email);
    printf("  plan      %s\n", lic->plan);
    printf("  id        %s\n", lic->id);
    if (lic->issued[0])
        printf("  issued    %s\n", lic->issued);
    printf("  expires   %s\n", lic->expires);
}

void license_require(const char *feature)
{
    struct license lic;
    char path[4096] = "";
    int r;

    if (!license_enabled())
        return;
    r = license_find(&lic, path, sizeof(path));
    if (r == LIC_OK)
        return;
    fprintf(stderr, "pqswitch: %s needs a pq-switch licence: %s", feature, license_strerror(r));
    if (r == LIC_EXPIRED)
        fprintf(stderr, " (expired %s)", lic.expires);
    if (path[0] != '\0')
        fprintf(stderr, "\n  licence file: %s", path);
    fputs("\n  Free without a licence: check, scan, migrate --dry-run, rollback, keygen, seal, open, sign, verify.\n"
          BUY_TEXT, stderr);
    exit(3);
}

static int mkdir_parents(char *path)
{
    char *p;
    for (p = path + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(path, 0755) != 0 && errno != EEXIST) {
            *p = '/';
            return 0;
        }
        *p = '/';
    }
    return 1;
}

static int copy_file(const char *from, const char *to)
{
    char tmp[4200], buf[8192];
    FILE *in = fopen(from, "rb"), *out;
    size_t n;
    int fd, ok = 1;

    if (in == NULL)
        return 0;
    snprintf(tmp, sizeof(tmp), "%s.tmp", to);
    unlink(tmp);
    if ((fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644)) < 0 || (out = fdopen(fd, "wb")) == NULL) {
        fclose(in);
        return 0;
    }
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
        if (fwrite(buf, 1, n, out) != n)
            ok = 0;
    fclose(in);
    if (fclose(out) != 0)
        ok = 0;
    if (ok && rename(tmp, to) != 0)
        ok = 0;
    if (!ok)
        unlink(tmp);
    return ok;
}

static int has_flag(int argc, char **argv, const char *f)
{
    int i;
    for (i = 3; i < argc; i++)
        if (strcmp(argv[i], f) == 0)
            return 1;
    return 0;
}

static void license_usage(void)
{
    fputs("usage:\n"
          "  pqswitch license status\n"
          "  pqswitch license install FILE [--system]\n"
          "  pqswitch license remove [--system]\n", stderr);
    exit(2);
}

int cmd_license(int argc, char **argv)
{
    struct license lic;
    char path[4096];
    const char *sub = argc >= 3 ? argv[2] : "status";
    int r;

    if (strcmp(sub, "status") == 0) {
        if (!license_enabled()) {
            printf("Licence checks are off in this build (no licence key built in).\n");
            return 0;
        }
        path[0] = '\0';
        r = license_find(&lic, path, sizeof(path));
        if (r == LIC_NONE) {
            printf("No licence installed. Free features work; migrate needs a licence.\n" BUY_TEXT);
            return 1;
        }
        printf("Licence: %s\n  file      %s\n", license_strerror(r), path);
        if (r == LIC_OK || r == LIC_EXPIRED)
            print_license(&lic);
        if (r == LIC_EXPIRED)
            fputs("Renew:\n" BUY_TEXT, stdout);
        return r == LIC_OK ? 0 : 1;
    }

    if (strcmp(sub, "install") == 0 && argc >= 4 && argv[3][0] != '-') {
        int sys = has_flag(argc, argv, "--system");
        r = license_check_file(argv[3], &lic);
        if (r != LIC_OK) {
            fprintf(stderr, "pqswitch: %s: %s\n", argv[3], license_strerror(r));
            return 1;
        }
        if (sys)
            snprintf(path, sizeof(path), "%s", SYSTEM_LICENSE);
        else if (!license_user_path(path, sizeof(path))) {
            fprintf(stderr, "pqswitch: HOME is not set; use --system\n");
            return 1;
        }
        if (!mkdir_parents(path) || !copy_file(argv[3], path)) {
            fprintf(stderr, "pqswitch: cannot write %s: %s%s\n", path, strerror(errno),
                    sys ? " (try with sudo)" : "");
            return 1;
        }
        printf("Installed licence to %s\n", path);
        print_license(&lic);
        return 0;
    }

    if (strcmp(sub, "remove") == 0) {
        if (has_flag(argc, argv, "--system"))
            snprintf(path, sizeof(path), "%s", SYSTEM_LICENSE);
        else if (!license_user_path(path, sizeof(path)))
            return 1;
        if (unlink(path) != 0) {
            fprintf(stderr, "pqswitch: cannot remove %s: %s\n", path, strerror(errno));
            return 1;
        }
        printf("Removed %s\n", path);
        return 0;
    }
    license_usage();
    return 2;
}
