#include "cetuspqccore.h"
#include "cetuspqclog.h"
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <string.h>

static FILE* g_log_file = NULL;
static int g_log_level = 1;

void cetus_log_init(const char* log_path) {
    if (g_log_file) {
        fclose(g_log_file);
    }
    g_log_file = fopen(log_path, "a");
    if (!g_log_file) {
        g_log_file = stderr;
    }
}

void cetus_log_set_level(int level) {
    if (level >= 0 && level <= 3) {
        g_log_level = level;
    }
}

void cetus_log(int level, const char* module, const char* fmt, ...) {
    if (level < g_log_level) return;
    
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    
    const char* level_str[] = {"DEBUG", "INFO", "WARN", "ERROR"};
    
    FILE* out = g_log_file ? g_log_file : stderr;
    
    fprintf(out, "[%s] [%s] [CETUS] ", time_buf, level <= 3 ? level_str[level] : "INFO");
    
    va_list args;
    va_start(args, fmt);
    vfprintf(out, fmt, args);
    va_end(args);
    
    fprintf(out, "\n");
    fflush(out);
}

void cetus_log_info(const char* module, const char* fmt, ...) {
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    
    fprintf(stderr, "[%s] [INFO] [%s] ", time_buf, module);
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fprintf(stderr, "\n");
}

void cetus_log_warn(const char* module, const char* fmt, ...) {
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    
    fprintf(stderr, "[%s] [WARN] [%s] ", time_buf, "CETUS");
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fprintf(stderr, "\n");
}

void cetus_log_error(const char* module, const char* fmt, ...) {
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    
    fprintf(stderr, "[%s] [ERROR] [%s] ", time_buf, "CETUS");
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fprintf(stderr, "\n");
}

void cetus_log_debug(const char* module, const char* fmt, ...) {
    (void)module;
    (void)fmt;
}

void cetus_log_tls_event(const char* event, const char* details) {
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    
    fprintf(stderr, "[%s] [TLS] [EVENT] %s: %s\n", time_buf, event, details);
}

void cetus_log_cleanup(void) {
    if (g_log_file && g_log_file != stderr) {
        fclose(g_log_file);
        g_log_file = NULL;
    }
}

