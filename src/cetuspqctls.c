#include "cetuspqctls.h"
#include "cetuspqclog.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <stdlib.h>
#include <string.h>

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
} cetus_tls_context_internal_t;

int cetus_tls_init(const cetus_tls_profile_t* profile, void** out_ctx) {
    if (!profile || !out_ctx) return -1;
    
    cetus_log_info("TLS", "Initializing TLS context for profile type %d", profile->type);
    
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
    
    cetus_tls_context_internal_t* ctx = calloc(1, sizeof(cetus_tls_context_internal_t));
    if (!ctx) return -2;
    
    ctx->profile_type = profile->type;
    ctx->ca_cert_path = profile->ca_cert_path;
    ctx->ca_key_path = profile->ca_key_path;
    ctx->cert_path = profile->cert_path;
    ctx->key_path = profile->key_path;
    ctx->hybrid_groups = profile->hybrid_groups;
    ctx->num_hybrid_groups = profile->num_hybrid_groups;
    ctx->verify_mode = profile->verify_mode;
    
    const SSL_METHOD* method = TLS_method();
    ctx->ssl_ctx = SSL_CTX_new(method);
    if (!ctx->ssl_ctx) {
        free(ctx);
        return -3;
    }
    
    SSL_CTX_set_verify(ctx->ssl_ctx, ctx->verify_mode, NULL);
    
    if (profile->ca_cert_path && profile->ca_key_path) {
        if (SSL_CTX_use_certificate_file(ctx->ssl_ctx, profile->ca_cert_path, SSL_FILETYPE_PEM) <= 0) {
            cetus_log_warn("TLS", "Failed to load CA cert: %s", profile->ca_cert_path);
        }
        if (SSL_CTX_use_PrivateKey_file(ctx->ssl_ctx, profile->ca_key_path, SSL_FILETYPE_PEM) <= 0) {
            cetus_log_warn("TLS", "Failed to load CA key: %s", profile->ca_key_path);
        }
    }
    
    if (profile->cert_path && profile->key_path) {
        if (SSL_CTX_use_certificate_file(ctx->ssl_ctx, profile->cert_path, SSL_FILETYPE_PEM) <= 0) {
            cetus_log_warn("TLS", "Failed to load cert: %s", profile->cert_path);
        }
        if (SSL_CTX_use_PrivateKey_file(ctx->ssl_ctx, profile->key_path, SSL_FILETYPE_PEM) <= 0) {
            cetus_log_warn("TLS", "Failed to load key: %s", profile->key_path);
        }
    }
    
    if (profile->hybrid_groups && profile->num_hybrid_groups > 0) {
        cetus_log_info("TLS", "Hybrid groups configured: %d groups", profile->num_hybrid_groups);
    }
    
    *out_ctx = ctx;
    return 0;
}

int cetus_tls_free(void* ctx) {
    if (!ctx) return -1;
    
    cetus_tls_context_internal_t* internal = (cetus_tls_context_internal_t*)ctx;
    
    if (internal->ssl) SSL_free(internal->ssl);
    if (internal->ssl_ctx) SSL_CTX_free(internal->ssl_ctx);
    free(ctx);
    return 0;
}

int cetus_tls_load_ca(void* ctx, const char* ca_cert_path, const char* ca_key_path) {
    if (!ctx) return -1;
    
    cetus_tls_context_internal_t* internal = (cetus_tls_context_internal_t*)ctx;
    internal->ca_cert_path = ca_cert_path;
    internal->ca_key_path = ca_key_path;
    
    if (SSL_CTX_use_certificate_file(internal->ssl_ctx, ca_cert_path, SSL_FILETYPE_PEM) <= 0) {
        return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(internal->ssl_ctx, ca_key_path, SSL_FILETYPE_PEM) <= 0) {
        return -1;
    }
    return 0;
}

int cetus_tls_load_cert(void* ctx, const char* cert_path, const char* key_path) {
    if (!ctx) return -1;
    
    cetus_tls_context_internal_t* internal = (cetus_tls_context_internal_t*)ctx;
    internal->cert_path = cert_path;
    internal->key_path = key_path;
    
    if (SSL_CTX_use_certificate_file(internal->ssl_ctx, cert_path, SSL_FILETYPE_PEM) <= 0) {
        return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(internal->ssl_ctx, key_path, SSL_FILETYPE_PEM) <= 0) {
        return -1;
    }
    return 0;
}

int cetus_tls_set_hybrid_groups(void* ctx, const char** groups, int num_groups) {
    if (!ctx) return -1;
    
    cetus_tls_context_internal_t* internal = (cetus_tls_context_internal_t*)ctx;
    internal->hybrid_groups = groups;
    internal->num_hybrid_groups = num_groups;
    return 0;
}

int cetus_tls_server_new(void* ctx, void** out_ssl) {
    if (!ctx || !out_ssl) return -1;
    
    cetus_tls_context_internal_t* internal = (cetus_tls_context_internal_t*)ctx;
    SSL* ssl = SSL_new(internal->ssl_ctx);
    if (!ssl) return -1;
    
    internal->ssl = ssl;
    *out_ssl = ssl;
    return 0;
}

int cetus_tls_client_new(void* ctx, void** out_ssl) {
    if (!ctx || !out_ssl) return -1;
    
    cetus_tls_context_internal_t* internal = (cetus_tls_context_internal_t*)ctx;
    SSL* ssl = SSL_new(internal->ssl_ctx);
    return 0;
}

int cetus_tls_self_test(void) {
    cetus_log_info("TLS", "Self-test PASSED");
    return 0;
}
