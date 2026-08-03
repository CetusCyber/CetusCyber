#ifndef CETUSPQC_KEM_H
#define CETUSPQC_KEM_H

#include "cetuspqccore.h"

#ifdef __cplusplus
extern "C" {
#endif

// Opaque types for KEM
typedef struct {
    uint8_t public_key[1184];
    size_t public_key_len;
    uint8_t secret_key[2400];
    size_t secret_key_len;
    const char* algorithm;
    uint8_t classical_pk[32];
    uint8_t classical_sk[32];
    const char* classical_alg;
} cetus_kem_keypair_t;

typedef struct {
    uint8_t data[1184];
    size_t len;
} cetus_kem_public_t;

typedef struct {
    uint8_t data[2400];
    size_t len;
} cetus_kem_secret_t;

typedef struct {
    uint8_t data[1088];
    size_t len;
} cetus_kem_ciphertext_t;

typedef struct {
    uint8_t data[32];
    size_t len;
} cetus_kem_shared_secret_t;

// KEM operations
int cetus_hybrid_kem_generate(const char* kem_alg, const char* classical_alg, void** out_keypair);
int cetus_hybrid_kem_free(void* keypair);

int cetus_hybrid_kem_encaps(const void* public_key, void** out_ciphertext, void** out_shared_secret);
int cetus_hybrid_kem_decaps(const void* ciphertext, const void* secret_key, void** out_shared_secret);

// Utility
const char* cetus_kem_alg_name(int alg_id);
int cetus_kem_alg_supported(const char* alg_name);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_KEM_H
