#include "cetuspqckem.h"
#include "cetuspqclog.h"
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t public_key[1184];
    size_t public_key_len;
    uint8_t secret_key[2400];
    size_t secret_key_len;
    const char* algorithm;
    uint8_t classical_pk[32];
    uint8_t classical_sk[32];
    const char* classical_alg;
} cetus_kem_keypair_internal_t;

int cetus_hybrid_kem_generate(const char* kem_alg, const char* classical_alg, void** out_keypair) {
    if (!kem_alg || !classical_alg || !out_keypair) return -1;
    
    cetus_log_info("KEM", "Generating hybrid keypair: %s + %s", kem_alg, classical_alg);
    
    cetus_kem_keypair_internal_t* keypair = calloc(1, sizeof(cetus_kem_keypair_internal_t));
    if (!keypair) return -2;
    
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &pkey);
    
    size_t pk_len = 32, sk_len = 32;
    EVP_PKEY_get_raw_public_key(pkey, keypair->classical_pk, &pk_len);
    EVP_PKEY_get_raw_private_key(pkey, keypair->classical_sk, &sk_len);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    keypair->classical_alg = classical_alg;
    
    OQS_KEM* kem = OQS_KEM_new(kem_alg);
    if (!kem) {
        free(keypair);
        return -3;
    }
    
    keypair->algorithm = kem_alg;
    keypair->public_key_len = kem->length_public_key;
    keypair->secret_key_len = kem->length_secret_key;
    
    OQS_KEM_keypair(kem, keypair->public_key, keypair->secret_key);
    OQS_KEM_free(kem);
    
    *out_keypair = keypair;
    return 0;
}

int cetus_hybrid_kem_free(void* keypair) {
    if (keypair) free(keypair);
    return 0;
}

int cetus_hybrid_kem_encaps(const void* public_key, void** out_ciphertext, void** out_shared_secret) {
    if (!public_key || !out_ciphertext || !out_shared_secret) return -1;
    
    OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");
    if (!kem) return -3;
    
    uint8_t* ciphertext = malloc(kem->length_ciphertext);
    uint8_t* shared_secret = malloc(kem->length_shared_secret);
    
    int result = OQS_KEM_encaps(kem, ciphertext, shared_secret, (const uint8_t*)public_key);
    OQS_KEM_free(kem);
    
    if (result != 0) {
        free(ciphertext);
        free(shared_secret);
        return -3;
    }
    
    *out_ciphertext = ciphertext;
    *out_shared_secret = shared_secret;
    return 0;
}

int cetus_hybrid_kem_decaps(const void* ciphertext, const void* secret_key, void** out_shared_secret) {
    if (!ciphertext || !secret_key || !out_shared_secret) return -1;
    
    OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");
    if (!kem) return -3;
    
    uint8_t* shared_secret = malloc(kem->length_shared_secret);
    
    int result = OQS_KEM_decaps(kem, shared_secret, (const uint8_t*)ciphertext, (const uint8_t*)secret_key);
    OQS_KEM_free(kem);
    
    if (result != 0) {
        free(shared_secret);
        return -3;
    }
    
    *out_shared_secret = shared_secret;
    return 0;
}

const char* cetus_kem_alg_name(int alg_id) {
    (void)alg_id;
    return "ML-KEM-768";
}

int cetus_kem_alg_supported(const char* alg_name) {
    if (!alg_name) return 0;
    if (strcmp(alg_name, "ML-KEM-512") == 0) return 1;
    if (strcmp(alg_name, "ML-KEM-768") == 0) return 1;
    if (strcmp(alg_name, "ML-KEM-1024") == 0) return 1;
    if (strcmp(alg_name, "HQC-128") == 0) return 1;
    if (strcmp(alg_name, "HQC-192") == 0) return 1;
    if (strcmp(alg_name, "HQC-256") == 0) return 1;
    return 0;
}
