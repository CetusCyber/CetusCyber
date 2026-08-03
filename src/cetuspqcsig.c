#include "cetuspqcsig.h"
#include "cetuspqclog.h"
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t public_key[2592];
    size_t public_key_len;
    uint8_t secret_key[4896];
    size_t secret_key_len;
    const char* algorithm;
    uint8_t classical_pk[32];
    uint8_t classical_sk[64];
    const char* classical_alg;
} cetus_sig_keypair_internal_t;

int cetus_hybrid_sig_generate(const char* sig_alg, const char* classical_alg, void** out_keypair) {
    if (!sig_alg || !classical_alg || !out_keypair) return -1;
    
    cetus_log_info("SIG", "Generating hybrid signature keypair: %s + %s", sig_alg, classical_alg);
    
    cetus_sig_keypair_internal_t* keypair = calloc(1, sizeof(cetus_sig_keypair_internal_t));
    if (!keypair) return -2;
    
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!ctx) {
        free(keypair);
        return -3;
    }
    
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    
    if (!pkey) {
        free(keypair);
        return -3;
    }
    
    size_t pk_len = 32, sk_len = 64;
    EVP_PKEY_get_raw_public_key(pkey, keypair->classical_pk, &pk_len);
    EVP_PKEY_get_raw_private_key(pkey, keypair->classical_sk, &sk_len);
    EVP_PKEY_free(pkey);
    keypair->classical_alg = classical_alg;
    
    OQS_SIG* sig = OQS_SIG_new(sig_alg);
    if (!sig) {
        free(keypair);
        return -3;
    }
    
    keypair->algorithm = sig_alg;
    keypair->public_key_len = sig->length_public_key;
    keypair->secret_key_len = sig->length_secret_key;
    
    OQS_SIG_keypair(sig, keypair->public_key, keypair->secret_key);
    OQS_SIG_free(sig);
    
    *out_keypair = keypair;
    cetus_log_info("SIG", "Generated hybrid signature keypair: %s + %s", sig_alg, classical_alg);
    return 0;
}

int cetus_hybrid_sig_free(void* keypair) {
    if (keypair) free(keypair);
    return 0;
}

int cetus_hybrid_sig_sign(const void* secret_key, const uint8_t* message, size_t msg_len, void** out_signature) {
    if (!secret_key || !message || !out_signature) return -1;
    
    OQS_SIG* sig = OQS_SIG_new("ML-DSA-65");
    if (!sig) return -3;
    
    uint8_t* signature = malloc(sig->length_signature);
    if (!signature) {
        OQS_SIG_free(sig);
        return -2;
    }
    
    size_t sig_len;
    int result = OQS_SIG_sign(sig, signature, &sig_len, message, msg_len, (const uint8_t*)secret_key);
    OQS_SIG_free(sig);
    
    if (result != OQS_SUCCESS) {
        free(signature);
        return -3;
    }
    
    *out_signature = signature;
    return 0;
}

int cetus_hybrid_sig_verify(const void* public_key, const uint8_t* message, size_t msg_len, const void* signature) {
    if (!public_key || !message || !signature) return -1;
    
    OQS_SIG* sig = OQS_SIG_new("ML-DSA-65");
    if (!sig) return -3;
    
    int result = OQS_SIG_verify(sig, message, msg_len, (const uint8_t*)signature, sig->length_signature, (const uint8_t*)public_key);
    OQS_SIG_free(sig);
    
    return (result == 0) ? 0 : -3;
}

const char* cetus_sig_alg_name(int alg_id) {
    (void)alg_id;
    return "ML-DSA-65";
}

int cetus_sig_alg_supported(const char* alg_name) {
    if (!alg_name) return 0;
    if (strcmp(alg_name, "ML-DSA-44") == 0) return 1;
    if (strcmp(alg_name, "ML-DSA-65") == 0) return 1;
    if (strcmp(alg_name, "ML-DSA-87") == 0) return 1;
    if (strcmp(alg_name, "Falcon-512") == 0) return 1;
    if (strcmp(alg_name, "Falcon-1024") == 0) return 1;
    return 0;
}
