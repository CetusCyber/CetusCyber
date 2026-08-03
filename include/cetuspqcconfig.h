#ifndef CETUSPQC_CONFIG_H
#define CETUSPQC_CONFIG_H

#include "cetuspqccore.h"
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// Paths
// ============================================================================
#define CETUSPQC_KEYS_PATH "$HOME/cetuspqccore/keys"
#define CETUSPQC_CERTS_PATH "$HOME/cetuspqccore/certs"
#define CETUSPQC_LOGS_PATH "$HOME/cetuspqccore/logs"
#define CETUSPQC_CONFIG_PATH "$HOME/cetuspqccore/config"

// ============================================================================
// Profiles
// ============================================================================
typedef enum {
    CETUS_PROFILE_DEFAULT = 0,
    CETUS_PROFILE_IOT = 1,
    CETUS_PROFILE_SERVER = 2,
    CETUS_PROFILE_CLIENT = 3,
    CETUS_PROFILE_CA = 4
} cetus_profile_t;

// ============================================================================
// Default Algorithms
// ============================================================================
#define CETUSPQC_KEM_ALG_DEFAULT "ML-KEM-768"
#define CETUSPQC_SIG_ALG_DEFAULT "ML-DSA-65"
#define CETUSPQC_CLASSICAL_KEM "X25519"
#define CETUSPQC_CLASSICAL_SIG "Ed25519"

// ============================================================================
// Limits
// ============================================================================
#define CETUSPQC_MAX_KEY_HISTORY 10
#define CETUSPQC_MAX_CERTS 100
#define CETUSPQC_ROTATION_INTERVAL_MS 30000

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_CONFIG_H
