#ifndef CETUSPQC_KEYS_H
#define CETUSPQC_KEYS_H

#include "cetuspqccore.h"
#include <time.h>
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

// Key info structure
typedef struct {
    uint64_t key_id;
    time_t created_at;
    int active;
    void* kem_keypair;
    void* sig_keypair;
} cetus_key_info_t;

// Key manager structure
typedef struct {
    cetus_key_info_t keys[10];
    int count;
    int current_index;
    uint64_t next_key_id;
    int rotation_interval_sec;
    int running;
    pthread_t rotation_thread;
    pthread_mutex_t mutex;
} cetus_key_manager_t;

int cetus_key_manager_init(cetus_key_manager_t** out_mgr, int rotation_interval_sec);
int cetus_key_manager_free(cetus_key_manager_t* mgr);

int cetus_key_manager_add_key(cetus_key_manager_t* mgr, void* kem_keypair, void* sig_keypair);
int cetus_key_manager_rotate(cetus_key_manager_t* mgr);
int cetus_key_manager_get_active(const cetus_key_manager_t* mgr, void** out_kem, void** out_sig);
int cetus_key_manager_get_history(const cetus_key_manager_t* mgr, void** out_keys, int* out_count);

int cetus_key_rotation_start(cetus_key_manager_t* mgr);
int cetus_key_rotation_stop(cetus_key_manager_t* mgr);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_KEYS_H
