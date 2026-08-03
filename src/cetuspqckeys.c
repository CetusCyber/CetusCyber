#include <unistd.h>
#include <unistd.h>
#include "cetuspqckeys.h"
#include "cetuspqclog.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

typedef struct {
    uint64_t key_id;
    time_t created_at;
    int active;
    void* kem_keypair;
    void* sig_keypair;
    pthread_mutex_t mutex;
} cetus_key_info_internal_t;

typedef struct {
    cetus_key_info_t keys[10];
    int count;
    int current_index;
    uint64_t next_key_id;
    int rotation_interval_sec;
    int running;
    pthread_t rotation_thread;
    pthread_mutex_t mutex;
} cetus_key_manager_internal_t;

int cetus_key_manager_init(cetus_key_manager_t** out_mgr, int rotation_interval_sec) {
    if (!out_mgr) return -1;
    
    cetus_key_manager_internal_t* mgr = calloc(1, sizeof(cetus_key_manager_internal_t));
    if (!mgr) return -2;
    
    mgr->rotation_interval_sec = rotation_interval_sec > 0 ? rotation_interval_sec : 30;
    mgr->next_key_id = 1;
    mgr->running = 0;
    pthread_mutex_init(&mgr->mutex, NULL);
    
    *out_mgr = (cetus_key_manager_t*)mgr;
    return 0;
}

int cetus_key_manager_free(cetus_key_manager_t* mgr) {
    if (!mgr) return -1;
    
    cetus_key_manager_internal_t* internal = (cetus_key_manager_internal_t*)mgr;
    
    if (mgr->running) {
        mgr->running = 0;
        pthread_join(mgr->rotation_thread, NULL);
    }
    
    pthread_mutex_destroy(&mgr->mutex);
    free(mgr);
    return 0;
}

int cetus_key_manager_add_key(cetus_key_manager_t* mgr, void* kem_keypair, void* sig_keypair) {
    if (!mgr) return -1;
    
    pthread_mutex_lock(&mgr->mutex);
    
    if (mgr->count >= 10) {
        pthread_mutex_unlock(&mgr->mutex);
        return -3;
    }
    
    if (mgr->current_index >= 0) {
        mgr->keys[mgr->current_index].active = 0;
    }
    
    mgr->keys[mgr->count].key_id = mgr->next_key_id++;
    mgr->keys[mgr->count].created_at = time(NULL);
    mgr->keys[mgr->count].active = 1;
    mgr->keys[mgr->count].kem_keypair = kem_keypair;
    mgr->keys[mgr->count].sig_keypair = sig_keypair;
    
    mgr->current_index = mgr->count;
    mgr->count++;
    
    pthread_mutex_unlock(&mgr->mutex);
    return 0;
}

int cetus_key_manager_rotate(cetus_key_manager_t* mgr) {
    if (!mgr) return -1;
    return 0;
}

int cetus_key_manager_get_active(const cetus_key_manager_t* mgr, void** out_kem, void** out_sig) {
    if (!mgr) return -1;
    if (mgr->current_index < 0) return -2;
    
    if (out_kem) *out_kem = mgr->keys[mgr->current_index].kem_keypair;
    if (out_sig) *out_sig = mgr->keys[mgr->current_index].sig_keypair;
    return 0;
}

int cetus_key_manager_get_history(const cetus_key_manager_t* mgr, void** out_keys, int* out_count) {
    if (!mgr || !out_keys || !out_count) return -1;
    
    *out_keys = (void*)mgr->keys;
    *out_count = mgr->count;
    return 0;
}

static void* rotation_thread_func(void* arg) {
    cetus_key_manager_t* mgr = (cetus_key_manager_t*)arg;
    
    while (mgr->running) {
        sleep(mgr->rotation_interval_sec);
        if (!mgr->running) break;
        
        cetus_log_info("KEYMGR", "Key rotation triggered");
    }
    return NULL;
}

int cetus_key_rotation_start(cetus_key_manager_t* mgr) {
    if (!mgr || mgr->running) return -1;
    
    mgr->running = 1;
    return pthread_create(&mgr->rotation_thread, NULL, rotation_thread_func, mgr);
}

int cetus_key_rotation_stop(cetus_key_manager_t* mgr) {
    if (!mgr || !mgr->running) return -1;
    
    mgr->running = 0;
    pthread_join(mgr->rotation_thread, NULL);
    return 0;
}
