/*
 * libpqswitch: drop-in post-quantum replacements for common RSA uses,
 * built on the algorithms that ship with OpenSSL 3.5 and later.
 *
 *   RSA-OAEP key wrapping / encryption -> pqs_seal / pqs_open
 *       hybrid ML-KEM-768 + X25519 (X25519MLKEM768), HKDF-SHA256, AES-256-GCM
 *   RSA signatures                      -> pqs_sign / pqs_verify
 *       ML-DSA-65 by default, SLH-DSA-SHA2-128s for long-lived signatures
 *
 * All functions return PQS_OK (0) on success or a negative PQS_ERR_* code.
 */
#ifndef PQSWITCH_H
#define PQSWITCH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <openssl/evp.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQS_OK              0
#define PQS_ERR_UNSUPPORTED -1  /* OpenSSL older than 3.5 or algorithm missing */
#define PQS_ERR_ARG         -2
#define PQS_ERR_CRYPTO      -3  /* an OpenSSL call failed */
#define PQS_ERR_FORMAT      -4  /* malformed sealed message or key file */
#define PQS_ERR_AUTH        -5  /* decryption or signature check failed */
#define PQS_ERR_MEMORY      -6

/* Sealed message layout: "PQS" | version | kem id | KEM ciphertext | AES-GCM ciphertext | 16-byte tag */
#define PQS_SEAL_VERSION    1
#define PQS_KEM_X25519MLKEM768 1

typedef enum {
    PQS_SIG_ML_DSA_65 = 1,          /* general purpose, default */
    PQS_SIG_SLH_DSA_SHA2_128S = 2   /* long-lived: firmware, root CAs */
} pqs_sig_alg;

/* Library and OpenSSL version checks. */
const char *pqs_version(void);
/* Returns 1 if the linked OpenSSL is 3.5+ and offers every algorithm pq-switch uses. */
int pqs_supported(void);
const char *pqs_strerror(int err);

/* ---- Hybrid KEM keys (X25519MLKEM768) ---- */
int pqs_kem_keygen(EVP_PKEY **out);
/* Raw key bytes: public is 1216 bytes, private is 2432 bytes. Free *out with OPENSSL_free. */
int pqs_kem_export_public(const EVP_PKEY *key, unsigned char **out, size_t *outlen);
int pqs_kem_export_private(const EVP_PKEY *key, unsigned char **out, size_t *outlen);
int pqs_kem_import_public(const unsigned char *in, size_t inlen, EVP_PKEY **out);
int pqs_kem_import_private(const unsigned char *in, size_t inlen, EVP_PKEY **out);
/* OpenSSL has no PEM encoding for hybrid keys, so pq-switch uses its own armored format. */
int pqs_kem_write_public_pem(FILE *fp, const EVP_PKEY *key);
int pqs_kem_write_private_pem(FILE *fp, const EVP_PKEY *key);
int pqs_kem_read_pem(FILE *fp, EVP_PKEY **out, int *is_private);

/* ---- Seal / open: replacement for RSA-OAEP encryption ---- */
/* aad may be NULL. Free *out with OPENSSL_free. */
int pqs_seal(EVP_PKEY *recipient_pub,
             const unsigned char *aad, size_t aadlen,
             const unsigned char *pt, size_t ptlen,
             unsigned char **out, size_t *outlen);
int pqs_open(EVP_PKEY *recipient_priv,
             const unsigned char *aad, size_t aadlen,
             const unsigned char *sealed, size_t sealedlen,
             unsigned char **out, size_t *outlen);
/* Bytes pqs_seal adds to the plaintext. */
size_t pqs_seal_overhead(void);

/* ---- Signatures: replacement for RSA signing ---- */
/* Keys from pqs_sig_keygen use standard OpenSSL PEM (PEM_write_PrivateKey etc.). */
int pqs_sig_keygen(pqs_sig_alg alg, EVP_PKEY **out);
int pqs_sign(EVP_PKEY *priv, const unsigned char *msg, size_t msglen,
             unsigned char **sig, size_t *siglen);
/* Returns PQS_OK if valid, PQS_ERR_AUTH if not. */
int pqs_verify(EVP_PKEY *pub, const unsigned char *msg, size_t msglen,
               const unsigned char *sig, size_t siglen);
const char *pqs_sig_alg_name(pqs_sig_alg alg);

#ifdef __cplusplus
}
#endif
#endif /* PQSWITCH_H */
