#ifndef CETUSPQC_CORE_H
#define CETUSPQC_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// Error Codes
// ============================================================================
typedef enum {
    CETUS_OK = 0,
    CETUS_ERR_INVALID_ARG = -1,
    CETUS_ERR_MEMORY = -2,
    CETUS_ERR_CRYPTO = -3,
    CETUS_ERR_NOT_FOUND = -4,
    CETUS_ERR_ALREADY_EXISTS = -5,
    CETUS_ERR_PERMISSION = -6,
    CETUS_ERR_INVALID_STATE = -7,
    CETUS_ERR_IO = -8,
    CETUS_ERR_VERIFY = -9,
    CETUS_ERR_EXPIRED = -10,
    CETUS_ERR_REVOKED = -11,
    CETUS_ERR_UNSUPPORTED = -12
} cetus_result_t;

// ============================================================================
// Version Info
// ============================================================================
#define CETUSPQC_VERSION_MAJOR 0
#define CETUSPQC_VERSION_MINOR 1
#define CETUSPQC_VERSION_PATCH 0
#define CETUSPQC_VERSION_STRING "0.1.0"

const char* cetuspqc_version(void);

// ============================================================================
// Logging
// ============================================================================
typedef enum {
    CETUS_LOG_DEBUG = 0,
    CETUS_LOG_INFO = 1,
    CETUS_LOG_WARN = 2,
    CETUS_LOG_ERROR = 3
} cetus_log_level_t;

void cetus_log_set_level(int level);
void cetus_log(int level, const char* module, const char* fmt, ...);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_CORE_H
