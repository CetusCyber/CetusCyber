#ifndef CETUSPQC_LOG_H
#define CETUSPQC_LOG_H

#include "cetuspqccore.h"

#ifdef __cplusplus
extern "C" {
#endif

void cetus_log_init(const char* log_path);
void cetus_log_set_level(int level);
void cetus_log(int level, const char* module, const char* fmt, ...);
void cetus_log_info(const char* module, const char* fmt, ...);
void cetus_log_warn(const char* module, const char* fmt, ...);
void cetus_log_error(const char* module, const char* fmt, ...);
void cetus_log_debug(const char* module, const char* fmt, ...);
void cetus_log_tls_event(const char* event, const char* details);
void cetus_log_cleanup(void);

#ifdef __cplusplus
}
#endif

#endif // CETUSPQC_LOG_H
