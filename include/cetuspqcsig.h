#ifndef CETUSPQC_SIG_H
#define CETUSPQC_SIG_H

#include "cetuspqccore.h"

#ifdef __cplusplus
extern "C" {
#endif

// Opaque types for Signature
typedef struct {
    uint8_t public_key[2592];
    size_t public_key_len;
    uint8_t secret_key[4896];
    size_t secret_key_len;
    const char* algorithm;
    uint8_t classical_pk[32];
    uint8_t classical_sk[32];
    const char* classical_alg;
} cetus_sig_keypair_t;

typedef struct {
    uint8_t data[2592];
    size_t len;
} cetus_sig_public_t;

typedef struct {
    uint8_t data[4896];
    size_t len;
} cetus_sig_secret_t;

typedef struct {
    uint8_t data[4627];
    size_t len;
} cetus_sig_signature_t;

// Signature operations
int cetus_hybrid_sig_generate(const char* sig_alg, const char* classical_alg, void** out_keypair);
int cetus_hybrid_sig_free(void* keypair);

int cetus_hybrid_sig_sign(const void* secret_key, const uint8_t* message, size_t msg_len, void** out_signature);
int cetus_hybrid_sig_verify(const void* public_key, const uint8_t* message, size_t msg_len, const void* signature);

// Utility
const char* cetus_sig_alg_name(int alg_id);
int cetus_sig_alg_supported(const char* alg_name);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_SIG_H
