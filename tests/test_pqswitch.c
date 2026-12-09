/* Tests for libpqswitch. Exit 77 (skipped) when OpenSSL is older than 3.5. */
#include "pqswitch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>

static int failures = 0;

#define CHECK(cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

/* Like CHECK, but stops the current test: later steps depend on this one. */
#define REQUIRE(cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; goto done; } \
} while (0)

static void test_seal_roundtrip(void)
{
    EVP_PKEY *key = NULL, *pub = NULL;
    unsigned char *raw = NULL, *sealed = NULL, *opened = NULL;
    size_t rawlen = 0, sealedlen = 0, openedlen = 0;
    const unsigned char msg[] = "a 32-byte AES key would go here!";
    const unsigned char aad[] = "context";

    REQUIRE(pqs_kem_keygen(&key) == PQS_OK);
    REQUIRE(pqs_kem_export_public(key, &raw, &rawlen) == PQS_OK && rawlen == 1216);
    REQUIRE(pqs_kem_import_public(raw, rawlen, &pub) == PQS_OK);

    /* Seal to the imported public key, open with the private key. */
    REQUIRE(pqs_seal(pub, aad, sizeof(aad), msg, sizeof(msg), &sealed, &sealedlen) == PQS_OK);
    REQUIRE(sealedlen == sizeof(msg) + pqs_seal_overhead());
    CHECK(pqs_open(key, aad, sizeof(aad), sealed, sealedlen, &opened, &openedlen) == PQS_OK);
    CHECK(openedlen == sizeof(msg) && memcmp(opened, msg, sizeof(msg)) == 0);
    OPENSSL_free(opened); opened = NULL;

    /* Wrong associated data is rejected. */
    CHECK(pqs_open(key, (const unsigned char *)"other", 5, sealed, sealedlen,
                   &opened, &openedlen) == PQS_ERR_AUTH);

    /* Any flipped bit is rejected: in the KEM ciphertext, the body and the tag. */
    size_t positions[] = { 10, 5 + 1120 + 3, sealedlen - 1 }; /* KEM ct, body, tag */
    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); i++) {
        sealed[positions[i]] ^= 0x01;
        CHECK(pqs_open(key, aad, sizeof(aad), sealed, sealedlen, &opened, &openedlen) == PQS_ERR_AUTH);
        sealed[positions[i]] ^= 0x01;
    }

    /* Bad header and truncation are format errors. */
    sealed[3] = 99;
    CHECK(pqs_open(key, aad, sizeof(aad), sealed, sealedlen, &opened, &openedlen) == PQS_ERR_FORMAT);
    sealed[3] = PQS_SEAL_VERSION;
    CHECK(pqs_open(key, aad, sizeof(aad), sealed, 100, &opened, &openedlen) == PQS_ERR_FORMAT);

    /* A public-only key cannot open. */
    CHECK(pqs_open(pub, aad, sizeof(aad), sealed, sealedlen, &opened, &openedlen) != PQS_OK);

done:
    OPENSSL_free(raw);
    OPENSSL_free(sealed);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(key);
}

static void test_seal_empty(void)
{
    EVP_PKEY *key = NULL;
    unsigned char *sealed = NULL, *opened = NULL;
    size_t sealedlen = 0, openedlen = 1;

    REQUIRE(pqs_kem_keygen(&key) == PQS_OK);
    REQUIRE(pqs_seal(key, NULL, 0, NULL, 0, &sealed, &sealedlen) == PQS_OK);
    REQUIRE(pqs_open(key, NULL, 0, sealed, sealedlen, &opened, &openedlen) == PQS_OK);
    CHECK(openedlen == 0);
done:
    OPENSSL_free(opened);
    OPENSSL_free(sealed);
    EVP_PKEY_free(key);
}

static void test_pem_roundtrip(void)
{
    EVP_PKEY *key = NULL, *priv = NULL, *pub = NULL;
    unsigned char *sealed = NULL, *opened = NULL;
    size_t sealedlen = 0, openedlen = 0;
    int is_priv = -1;
    FILE *fp;

    REQUIRE(pqs_kem_keygen(&key) == PQS_OK);

    REQUIRE((fp = tmpfile()) != NULL);
    CHECK(pqs_kem_write_private_pem(fp, key) == PQS_OK);
    rewind(fp);
    CHECK(pqs_kem_read_pem(fp, &priv, &is_priv) == PQS_OK && is_priv == 1);
    fclose(fp);

    REQUIRE((fp = tmpfile()) != NULL);
    CHECK(pqs_kem_write_public_pem(fp, key) == PQS_OK);
    rewind(fp);
    CHECK(pqs_kem_read_pem(fp, &pub, &is_priv) == PQS_OK && is_priv == 0);
    fclose(fp);
    REQUIRE(priv != NULL && pub != NULL);

    REQUIRE(pqs_seal(pub, NULL, 0, (const unsigned char *)"hi", 2, &sealed, &sealedlen) == PQS_OK);
    REQUIRE(pqs_open(priv, NULL, 0, sealed, sealedlen, &opened, &openedlen) == PQS_OK);
    CHECK(openedlen == 2 && memcmp(opened, "hi", 2) == 0);

done:
    OPENSSL_free(opened);
    OPENSSL_free(sealed);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(key);
}

static void test_sig(pqs_sig_alg alg)
{
    EVP_PKEY *key = NULL, *pub = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    const unsigned char msg[] = "firmware image v1.2.3";
    BIO *bio;

    printf("signature: %s\n", pqs_sig_alg_name(alg));
    REQUIRE(pqs_sig_keygen(alg, &key) == PQS_OK);
    REQUIRE(pqs_sign(key, msg, sizeof(msg), &sig, &siglen) == PQS_OK);

    /* Verify with a public key that went through standard PEM. */
    bio = BIO_new(BIO_s_mem());
    CHECK(PEM_write_bio_PUBKEY(bio, key) == 1);
    pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    REQUIRE(pub != NULL);

    CHECK(pqs_verify(pub, msg, sizeof(msg), sig, siglen) == PQS_OK);
    CHECK(pqs_verify(pub, (const unsigned char *)"tampered", 8, sig, siglen) == PQS_ERR_AUTH);
    sig[0] ^= 0x01;
    CHECK(pqs_verify(pub, msg, sizeof(msg), sig, siglen) == PQS_ERR_AUTH);

done:
    OPENSSL_free(sig);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(key);
}

static void test_args(void)
{
    EVP_PKEY *sigkey = NULL;
    unsigned char *out = NULL;
    size_t outlen = 0;

    CHECK(pqs_seal(NULL, NULL, 0, NULL, 0, &out, &outlen) == PQS_ERR_ARG);
    CHECK(pqs_sig_keygen((pqs_sig_alg)42, &sigkey) == PQS_ERR_ARG);
    REQUIRE(pqs_sig_keygen(PQS_SIG_ML_DSA_65, &sigkey) == PQS_OK);
    /* A signature key is not a KEM key. */
    CHECK(pqs_seal(sigkey, NULL, 0, NULL, 0, &out, &outlen) == PQS_ERR_ARG);
done:
    EVP_PKEY_free(sigkey);
}

int main(void)
{
    printf("libpqswitch %s on %s\n", pqs_version(), OpenSSL_version(OPENSSL_VERSION));
    if (!pqs_supported()) {
        printf("SKIP: %s\n", pqs_strerror(PQS_ERR_UNSUPPORTED));
        return 77;
    }
    test_seal_roundtrip();
    test_seal_empty();
    test_pem_roundtrip();
    test_sig(PQS_SIG_ML_DSA_65);
    test_sig(PQS_SIG_SLH_DSA_SHA2_128S);
    test_args();
    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
