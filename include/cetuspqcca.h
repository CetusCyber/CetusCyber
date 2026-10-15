#ifndef CETUSPQC_CA_H
#define CETUSPQC_CA_H

#include "cetuspqccore.h"
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CETUS_CA_TYPE_HYBRID = 0,
    CETUS_CA_TYPE_CLASSICAL = 1,
    CETUS_CA_TYPE_PQC = 2
} cetus_ca_type_t;

typedef struct {
    cetus_ca_type_t type;
    const char* ca_cn;
    const char* pqc_sig_alg;
    const char* classical_sig_alg;
    int validity_days;
} cetus_ca_config_t;

typedef struct {
    void* classical_key;
    void* pqc_keypair;
    const char* pqc_alg;
    int serial;
    time_t issued_at;
    time_t expires_at;
    int revoked;
    char subject_cn[256];
} cetus_cert_t;

typedef struct {
    void* classical_ca_key;
    void* pqc_sig;
    uint8_t* pqc_pk;
    uint8_t* pqc_sk;
    size_t pqc_pk_len;
    size_t pqc_sk_len;
    const char* pqc_alg;
    void* ca_cert;
    void* ca_name;
    int serial_counter;
} cetus_ca_t;

int cetus_ca_init(const cetus_ca_config_t* config, cetus_ca_t** out_ca);
int cetus_ca_free(cetus_ca_t* ca);

int cetus_ca_issue_cert(cetus_ca_t* ca, const char* cn, const char* ou, int validity_days, void** out_cert);
int cetus_ca_free_cert(void* cert);
int cetus_ca_verify_cert(cetus_ca_t* ca, void* cert);
int cetus_ca_revoke_cert(cetus_ca_t* ca, int serial);
int cetus_ca_get_cert(cetus_ca_t* ca, int serial, void** out_cert);
int cetus_ca_export(cetus_ca_t* ca, const char* output_dir);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_CA_H
