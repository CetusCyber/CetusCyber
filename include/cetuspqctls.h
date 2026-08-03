#ifndef CETUSPQC_TLS_H
#define CETUSPQC_TLS_H

#include "cetuspqccore.h"
#include <openssl/ssl.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CETUS_TLS_PROFILE_DEFAULT = 0,
    CETUS_TLS_PROFILE_SERVER = 1,
    CETUS_TLS_PROFILE_CLIENT = 2,
    CETUS_TLS_PROFILE_IOT = 3
} cetus_tls_profile_type_t;

typedef struct {
    int type;
    const char* ca_cert_path;
    const char* ca_key_path;
    const char* cert_path;
    const char* key_path;
    const char** hybrid_groups;
    int num_hybrid_groups;
    int verify_mode;
} cetus_tls_profile_t;

typedef struct {
    SSL_CTX* ssl_ctx;
    SSL* ssl;
    int profile_type;
    const char* ca_cert_path;
    const char* ca_key_path;
    const char* cert_path;
    const char* key_path;
    const char** hybrid_groups;
    int num_hybrid_groups;
    int verify_mode;
} cetus_tls_context_t;

int cetus_tls_init(const cetus_tls_profile_t* profile, void** out_ctx);
int cetus_tls_free(void* ctx);

int cetus_tls_load_ca(void* ctx, const char* ca_cert_path, const char* ca_key_path);
int cetus_tls_load_cert(void* ctx, const char* cert_path, const char* key_path);
int cetus_tls_set_hybrid_groups(void* ctx, const char** groups, int num_groups);

int cetus_tls_server_new(void* ctx, void** out_ssl);
int cetus_tls_client_new(void* ctx, void** out_ssl);

int cetus_tls_self_test(void);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_TLS_H
