#ifndef CETUSPQC_WRAPPER_H
#define CETUSPQC_WRAPPER_H

// Opaque type definitions for system types
typedef long time_t;
typedef unsigned long pthread_t;
typedef struct __pthread_mutex_s pthread_mutex_t;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct x509_st X509;
typedef struct x509_name_st X509_NAME;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef unsigned long size_t;
typedef struct __va_list_tag __va_list_tag;
typedef __va_list_tag va_list;

// Include our headers
#include "cetuspqccore.h"
#include "cetuspqckem.h"
#include "cetuspqcsig.h"
#include "cetuspqckeys.h"
#include "cetuspqcca.h"
#include "cetuspqctls.h"
#include "cetuspqcconfig.h"
#include "cetuspqclog.h"

#endif // CETUSPQC_WRAPPER_H
