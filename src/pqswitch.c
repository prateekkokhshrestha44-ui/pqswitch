#include "pqswitch.h"

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#define PQS_LIB_VERSION "0.1.0"

#define KEM_NAME        "X25519MLKEM768"
#define KEM_PUB_LEN     1216  /* 1184 ML-KEM-768 + 32 X25519 */
#define KEM_PRIV_LEN    2432  /* 2400 ML-KEM-768 + 32 X25519 */
#define KEM_CT_LEN      1120  /* 1088 ML-KEM-768 + 32 X25519 */
#define KEM_SS_LEN      64

#define HDR_LEN         5     /* "PQS" | version | kem id */
#define GCM_KEY_LEN     32
#define GCM_IV_LEN      12
#define GCM_TAG_LEN     16

static const char HKDF_INFO[] = "pq-switch/v1/seal/X25519MLKEM768/AES-256-GCM";

const char *pqs_version(void) { return PQS_LIB_VERSION; }

const char *pqs_strerror(int err)
{
    switch (err) {
    case PQS_OK:              return "ok";
    case PQS_ERR_UNSUPPORTED: return "OpenSSL 3.5 or later with ML-KEM, ML-DSA and SLH-DSA is required";
    case PQS_ERR_ARG:         return "invalid argument";
    case PQS_ERR_CRYPTO:      return "OpenSSL operation failed";
    case PQS_ERR_FORMAT:      return "malformed input";
    case PQS_ERR_AUTH:        return "authentication failed";
    case PQS_ERR_MEMORY:      return "out of memory";
    default:                  return "unknown error";
    }
}

const char *pqs_sig_alg_name(pqs_sig_alg alg)
{
    switch (alg) {
    case PQS_SIG_ML_DSA_65:         return "ML-DSA-65";
    case PQS_SIG_SLH_DSA_SHA2_128S: return "SLH-DSA-SHA2-128s";
    default:                        return NULL;
    }
}

static int keymgmt_available(const char *name)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(NULL, name, NULL);
    if (km == NULL)
        return 0;
    EVP_KEYMGMT_free(km);
    return 1;
}

int pqs_supported(void)
{
    if (OpenSSL_version_num() < 0x30500000L)
        return 0;
    return keymgmt_available(KEM_NAME)
        && keymgmt_available("ML-DSA-65")
        && keymgmt_available("SLH-DSA-SHA2-128s");
}

/* ------------------------------------------------------------------ */
/* KEM keys                                                            */
/* ------------------------------------------------------------------ */

int pqs_kem_keygen(EVP_PKEY **out)
{
    if (out == NULL)
        return PQS_ERR_ARG;
    *out = EVP_PKEY_Q_keygen(NULL, NULL, KEM_NAME);
    return *out != NULL ? PQS_OK : PQS_ERR_UNSUPPORTED;
}

static int is_kem_key(const EVP_PKEY *key)
{
    return key != NULL && EVP_PKEY_is_a(key, KEM_NAME);
}

static int export_param(const EVP_PKEY *key, const char *param, size_t expect,
                        unsigned char **out, size_t *outlen)
{
    size_t len = 0;
    unsigned char *buf;

    if (!is_kem_key(key) || out == NULL || outlen == NULL)
        return PQS_ERR_ARG;
    if (!EVP_PKEY_get_octet_string_param(key, param, NULL, 0, &len) || len != expect)
        return PQS_ERR_CRYPTO;
    if ((buf = OPENSSL_malloc(len)) == NULL)
        return PQS_ERR_MEMORY;
    if (!EVP_PKEY_get_octet_string_param(key, param, buf, len, &len)) {
        OPENSSL_clear_free(buf, len);
        return PQS_ERR_CRYPTO;
    }
    *out = buf;
    *outlen = len;
    return PQS_OK;
}

int pqs_kem_export_public(const EVP_PKEY *key, unsigned char **out, size_t *outlen)
{
    /* "pub" is settable only; the hybrid key exposes its public key as "encoded-pub-key". */
    return export_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, KEM_PUB_LEN, out, outlen);
}

int pqs_kem_export_private(const EVP_PKEY *key, unsigned char **out, size_t *outlen)
{
    return export_param(key, OSSL_PKEY_PARAM_PRIV_KEY, KEM_PRIV_LEN, out, outlen);
}

static int import_key(const unsigned char *in, size_t inlen, int selection,
                      const char *param, EVP_PKEY **out)
{
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int ret = PQS_ERR_CRYPTO;

    if (in == NULL || out == NULL)
        return PQS_ERR_ARG;
    *out = NULL;
    params[0] = OSSL_PARAM_construct_octet_string(param, (void *)in, inlen);
    params[1] = OSSL_PARAM_construct_end();

    ctx = EVP_PKEY_CTX_new_from_name(NULL, KEM_NAME, NULL);
    if (ctx == NULL) {
        ret = PQS_ERR_UNSUPPORTED;
        goto end;
    }
    if (EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, out, selection, params) <= 0)
        goto end;
    ret = PQS_OK;
end:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

int pqs_kem_import_public(const unsigned char *in, size_t inlen, EVP_PKEY **out)
{
    if (inlen != KEM_PUB_LEN)
        return PQS_ERR_FORMAT;
    return import_key(in, inlen, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, out);
}

int pqs_kem_import_private(const unsigned char *in, size_t inlen, EVP_PKEY **out)
{
    if (inlen != KEM_PRIV_LEN)
        return PQS_ERR_FORMAT;
    return import_key(in, inlen, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, out);
}

/* ------------------------------------------------------------------ */
/* Armored key files                                                   */
/* ------------------------------------------------------------------ */

#define PEM_PUB_LABEL  "PQSWITCH X25519MLKEM768 PUBLIC KEY"
#define PEM_PRIV_LABEL "PQSWITCH X25519MLKEM768 PRIVATE KEY"

static int write_armor(FILE *fp, const char *label, const unsigned char *der, size_t len)
{
    size_t b64len = 4 * ((len + 2) / 3);
    unsigned char *b64 = OPENSSL_malloc(b64len + 1);
    size_t i;
    int ok;

    if (b64 == NULL)
        return PQS_ERR_MEMORY;
    EVP_EncodeBlock(b64, der, (int)len);
    ok = fprintf(fp, "-----BEGIN %s-----\n", label) > 0;
    for (i = 0; ok && i < b64len; i += 64)
        ok = fprintf(fp, "%.*s\n", (int)(b64len - i < 64 ? b64len - i : 64), b64 + i) > 0;
    ok = ok && fprintf(fp, "-----END %s-----\n", label) > 0;
    OPENSSL_free(b64);
    return ok ? PQS_OK : PQS_ERR_CRYPTO;
}

int pqs_kem_write_public_pem(FILE *fp, const EVP_PKEY *key)
{
    unsigned char *raw = NULL;
    size_t len = 0;
    int ret;

    if (fp == NULL)
        return PQS_ERR_ARG;
    if ((ret = pqs_kem_export_public(key, &raw, &len)) != PQS_OK)
        return ret;
    ret = write_armor(fp, PEM_PUB_LABEL, raw, len);
    OPENSSL_free(raw);
    return ret;
}

int pqs_kem_write_private_pem(FILE *fp, const EVP_PKEY *key)
{
    unsigned char *raw = NULL;
    size_t len = 0;
    int ret;

    if (fp == NULL)
        return PQS_ERR_ARG;
    if ((ret = pqs_kem_export_private(key, &raw, &len)) != PQS_OK)
        return ret;
    ret = write_armor(fp, PEM_PRIV_LABEL, raw, len);
    OPENSSL_clear_free(raw, len);
    return ret;
}

int pqs_kem_read_pem(FILE *fp, EVP_PKEY **out, int *is_private)
{
    char line[256];
    char *b64 = NULL;
    size_t b64len = 0, cap = 0;
    unsigned char *raw = NULL;
    int state = 0; /* 0: before BEGIN, 1: in body, 2: after END */
    int priv = 0, rawlen, pad = 0, ret = PQS_ERR_FORMAT;

    if (fp == NULL || out == NULL)
        return PQS_ERR_ARG;

    while (state != 2 && fgets(line, sizeof(line), fp) != NULL) {
        size_t n = strcspn(line, "\r\n");
        line[n] = '\0';
        if (state == 0) {
            if (strcmp(line, "-----BEGIN " PEM_PUB_LABEL "-----") == 0) {
                state = 1;
            } else if (strcmp(line, "-----BEGIN " PEM_PRIV_LABEL "-----") == 0) {
                state = 1;
                priv = 1;
            }
            continue;
        }
        if (strncmp(line, "-----END ", 9) == 0) {
            const char *want = priv ? "-----END " PEM_PRIV_LABEL "-----"
                                    : "-----END " PEM_PUB_LABEL "-----";
            if (strcmp(line, want) != 0)
                goto end;
            state = 2;
            break;
        }
        if (b64len + n + 1 > cap) {
            size_t ncap = cap ? cap * 2 : 4096;
            char *nb;
            while (ncap < b64len + n + 1)
                ncap *= 2;
            if ((nb = OPENSSL_realloc(b64, ncap)) == NULL) {
                ret = PQS_ERR_MEMORY;
                goto end;
            }
            b64 = nb;
            cap = ncap;
        }
        memcpy(b64 + b64len, line, n);
        b64len += n;
    }
    if (state != 2 || b64len == 0 || b64len % 4 != 0)
        goto end;

    if ((raw = OPENSSL_malloc(b64len)) == NULL) {
        ret = PQS_ERR_MEMORY;
        goto end;
    }
    rawlen = EVP_DecodeBlock(raw, (unsigned char *)b64, (int)b64len);
    if (rawlen < 0)
        goto end;
    /* EVP_DecodeBlock keeps the zero bytes that stand for '=' padding. */
    if (b64[b64len - 1] == '=')
        pad++;
    if (b64[b64len - 2] == '=')
        pad++;
    rawlen -= pad;

    ret = priv ? pqs_kem_import_private(raw, (size_t)rawlen, out)
               : pqs_kem_import_public(raw, (size_t)rawlen, out);
    if (ret == PQS_OK && is_private != NULL)
        *is_private = priv;
end:
    if (raw != NULL)
        OPENSSL_clear_free(raw, b64len);
    if (b64 != NULL)
        OPENSSL_clear_free(b64, cap);
    return ret;
}

/* ------------------------------------------------------------------ */
/* Seal / open                                                         */
/* ------------------------------------------------------------------ */

size_t pqs_seal_overhead(void)
{
    return HDR_LEN + KEM_CT_LEN + GCM_TAG_LEN;
}

/* HKDF-SHA256(ikm = shared secret, salt = KEM ciphertext, info = label) -> AES key || IV.
 * The key is fresh for every message, so a derived IV is safe. */
static int derive_key_iv(const unsigned char *ss, size_t sslen,
                         const unsigned char *kem_ct, size_t ctlen,
                         unsigned char okm[GCM_KEY_LEN + GCM_IV_LEN])
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[5];
    int ok = 0;

    if (kdf == NULL)
        return 0;
    kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (kctx == NULL)
        return 0;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ss, sslen);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)kem_ct, ctlen);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)HKDF_INFO,
                                                  sizeof(HKDF_INFO) - 1);
    params[4] = OSSL_PARAM_construct_end();
    ok = EVP_KDF_derive(kctx, okm, GCM_KEY_LEN + GCM_IV_LEN, params) > 0;
    EVP_KDF_CTX_free(kctx);
    return ok;
}

static int gcm(int enc, const unsigned char okm[GCM_KEY_LEN + GCM_IV_LEN],
               const unsigned char *hdr, const unsigned char *aad, size_t aadlen,
               const unsigned char *in, size_t inlen, unsigned char *out,
               unsigned char tag[GCM_TAG_LEN])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len = 0, ok = 0;

    if (c == NULL)
        return 0;
    if (inlen > INT32_MAX || aadlen > INT32_MAX)
        goto end;
    if (EVP_CipherInit_ex2(c, EVP_aes_256_gcm(), okm, okm + GCM_KEY_LEN, enc, NULL) <= 0)
        goto end;
    if (EVP_CipherUpdate(c, NULL, &len, hdr, HDR_LEN) <= 0)
        goto end;
    if (aadlen > 0 && EVP_CipherUpdate(c, NULL, &len, aad, (int)aadlen) <= 0)
        goto end;
    if (inlen > 0 && EVP_CipherUpdate(c, out, &len, in, (int)inlen) <= 0)
        goto end;
    if (enc) {
        if (EVP_CipherFinal_ex(c, out + inlen, &len) <= 0
            || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN, tag) <= 0)
            goto end;
    } else {
        if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN, tag) <= 0
            || EVP_CipherFinal_ex(c, out + inlen, &len) <= 0)
            goto end;
    }
    ok = 1;
end:
    EVP_CIPHER_CTX_free(c);
    return ok;
}

int pqs_seal(EVP_PKEY *recipient_pub,
             const unsigned char *aad, size_t aadlen,
             const unsigned char *pt, size_t ptlen,
             unsigned char **out, size_t *outlen)
{
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char ss[KEM_SS_LEN], okm[GCM_KEY_LEN + GCM_IV_LEN];
    unsigned char *buf = NULL, *kem_ct;
    size_t ctlen = 0, sslen = 0, total;
    int ret = PQS_ERR_CRYPTO;

    if (!is_kem_key(recipient_pub) || out == NULL || outlen == NULL
        || (pt == NULL && ptlen > 0) || (aad == NULL && aadlen > 0))
        return PQS_ERR_ARG;
    if (ptlen > SIZE_MAX - pqs_seal_overhead())
        return PQS_ERR_ARG;

    total = pqs_seal_overhead() + ptlen;
    if ((buf = OPENSSL_malloc(total)) == NULL)
        return PQS_ERR_MEMORY;
    buf[0] = 'P'; buf[1] = 'Q'; buf[2] = 'S';
    buf[3] = PQS_SEAL_VERSION;
    buf[4] = PQS_KEM_X25519MLKEM768;
    kem_ct = buf + HDR_LEN;

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, recipient_pub, NULL);
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0
        || EVP_PKEY_encapsulate(ctx, NULL, &ctlen, NULL, &sslen) <= 0
        || ctlen != KEM_CT_LEN || sslen != KEM_SS_LEN
        || EVP_PKEY_encapsulate(ctx, kem_ct, &ctlen, ss, &sslen) <= 0)
        goto end;

    if (!derive_key_iv(ss, sslen, kem_ct, ctlen, okm))
        goto end;
    if (!gcm(1, okm, buf, aad, aadlen, pt, ptlen,
             kem_ct + KEM_CT_LEN, kem_ct + KEM_CT_LEN + ptlen))
        goto end;

    *out = buf;
    *outlen = total;
    buf = NULL;
    ret = PQS_OK;
end:
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(okm, sizeof(okm));
    if (buf != NULL)
        OPENSSL_clear_free(buf, total);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

int pqs_open(EVP_PKEY *recipient_priv,
             const unsigned char *aad, size_t aadlen,
             const unsigned char *sealed, size_t sealedlen,
             unsigned char **out, size_t *outlen)
{
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char ss[KEM_SS_LEN], okm[GCM_KEY_LEN + GCM_IV_LEN], tag[GCM_TAG_LEN];
    unsigned char *pt = NULL;
    const unsigned char *kem_ct, *body;
    size_t sslen = 0, ptlen;
    int ret = PQS_ERR_CRYPTO;

    if (!is_kem_key(recipient_priv) || sealed == NULL || out == NULL || outlen == NULL
        || (aad == NULL && aadlen > 0))
        return PQS_ERR_ARG;
    if (sealedlen < pqs_seal_overhead()
        || sealed[0] != 'P' || sealed[1] != 'Q' || sealed[2] != 'S'
        || sealed[3] != PQS_SEAL_VERSION || sealed[4] != PQS_KEM_X25519MLKEM768)
        return PQS_ERR_FORMAT;

    kem_ct = sealed + HDR_LEN;
    body = kem_ct + KEM_CT_LEN;
    ptlen = sealedlen - pqs_seal_overhead();
    memcpy(tag, body + ptlen, GCM_TAG_LEN);

    /* Allocate at least one byte so an empty plaintext still returns a valid pointer. */
    if ((pt = OPENSSL_malloc(ptlen + 1)) == NULL)
        return PQS_ERR_MEMORY;

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, recipient_priv, NULL);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0
        || EVP_PKEY_decapsulate(ctx, NULL, &sslen, kem_ct, KEM_CT_LEN) <= 0
        || sslen != KEM_SS_LEN
        || EVP_PKEY_decapsulate(ctx, ss, &sslen, kem_ct, KEM_CT_LEN) <= 0)
        goto end;
    if (!derive_key_iv(ss, sslen, kem_ct, KEM_CT_LEN, okm))
        goto end;
    if (!gcm(0, okm, sealed, aad, aadlen, body, ptlen, pt, tag)) {
        ret = PQS_ERR_AUTH;
        goto end;
    }

    *out = pt;
    *outlen = ptlen;
    pt = NULL;
    ret = PQS_OK;
end:
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(okm, sizeof(okm));
    if (pt != NULL)
        OPENSSL_clear_free(pt, ptlen + 1);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* ------------------------------------------------------------------ */
/* Signatures                                                          */
/* ------------------------------------------------------------------ */

int pqs_sig_keygen(pqs_sig_alg alg, EVP_PKEY **out)
{
    const char *name = pqs_sig_alg_name(alg);

    if (name == NULL || out == NULL)
        return PQS_ERR_ARG;
    *out = EVP_PKEY_Q_keygen(NULL, NULL, name);
    return *out != NULL ? PQS_OK : PQS_ERR_UNSUPPORTED;
}

static int is_sig_key(const EVP_PKEY *key)
{
    return key != NULL
        && (EVP_PKEY_is_a(key, "ML-DSA-65") || EVP_PKEY_is_a(key, "SLH-DSA-SHA2-128s"));
}

/* ML-DSA and SLH-DSA sign the whole message ("pure" mode), so no digest is named. */
int pqs_sign(EVP_PKEY *priv, const unsigned char *msg, size_t msglen,
             unsigned char **sig, size_t *siglen)
{
    EVP_MD_CTX *md = NULL;
    unsigned char *buf = NULL;
    size_t len = 0;
    int ret = PQS_ERR_CRYPTO;

    if (!is_sig_key(priv) || (msg == NULL && msglen > 0) || sig == NULL || siglen == NULL)
        return PQS_ERR_ARG;
    if ((md = EVP_MD_CTX_new()) == NULL)
        return PQS_ERR_MEMORY;
    if (EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, priv, NULL) <= 0
        || EVP_DigestSign(md, NULL, &len, msg, msglen) <= 0)
        goto end;
    if ((buf = OPENSSL_malloc(len)) == NULL) {
        ret = PQS_ERR_MEMORY;
        goto end;
    }
    if (EVP_DigestSign(md, buf, &len, msg, msglen) <= 0)
        goto end;
    *sig = buf;
    *siglen = len;
    buf = NULL;
    ret = PQS_OK;
end:
    OPENSSL_free(buf);
    EVP_MD_CTX_free(md);
    return ret;
}

int pqs_verify(EVP_PKEY *pub, const unsigned char *msg, size_t msglen,
               const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *md = NULL;
    int ret = PQS_ERR_CRYPTO, r;

    if (!is_sig_key(pub) || (msg == NULL && msglen > 0) || sig == NULL)
        return PQS_ERR_ARG;
    if ((md = EVP_MD_CTX_new()) == NULL)
        return PQS_ERR_MEMORY;
    if (EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, pub, NULL) <= 0)
        goto end;
    r = EVP_DigestVerify(md, sig, siglen, msg, msglen);
    ret = r == 1 ? PQS_OK : PQS_ERR_AUTH;
end:
    EVP_MD_CTX_free(md);
    return ret;
}
