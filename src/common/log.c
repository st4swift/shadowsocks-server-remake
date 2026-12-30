#include "ss2022_srv.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic ss_log_level_t g_log_level = SS_LOG_INFO;
static FILE *g_log_fp = NULL;

void ss_log_init(ss_log_level_t level, const char *log_file_path) {
    pthread_mutex_lock(&g_log_mu);
    atomic_store_explicit(&g_log_level, level, memory_order_relaxed);
    if (g_log_fp && g_log_fp != stderr) {
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    if (log_file_path && log_file_path[0] != '\0') {
        int fd = open(log_file_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0640);
        if (fd >= 0) {
            g_log_fp = fdopen(fd, "a");
            if (!g_log_fp) {
                close(fd);
            }
        }
    }
    pthread_mutex_unlock(&g_log_mu);
}

void ss_log_close(void) {
    pthread_mutex_lock(&g_log_mu);
    if (g_log_fp && g_log_fp != stderr) {
        fclose(g_log_fp);
    }
    g_log_fp = NULL;
    pthread_mutex_unlock(&g_log_mu);
}

void ss_log_set_level(ss_log_level_t level) {
    atomic_store_explicit(&g_log_level, level, memory_order_relaxed);
}

static const char *level_str(ss_log_level_t level) {
    switch (level) {
        case SS_LOG_DEBUG: return "DEBUG";
        case SS_LOG_INFO:  return "INFO ";
        case SS_LOG_WARN:  return "WARN ";
        case SS_LOG_ERROR: return "ERROR";
        default:           return "INFO ";
    }
}

void ss_log_write(ss_log_level_t level, const char *file, int line, const char *fmt, ...) {
    if (level < atomic_load_explicit(&g_log_level, memory_order_relaxed)) {
        return;
    }

    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm_now;
    localtime_r(&tv.tv_sec, &tm_now);

    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

    const char *base = strrchr(file, '/');
    base = base ? (base + 1) : file;

    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&g_log_mu);
    FILE *out = g_log_fp ? g_log_fp : stderr;
    fprintf(out, "%s.%03d [%s] %s:%d: %s\n",
            ts, (int)(tv.tv_usec / 1000), level_str(level), base, line, msg);
    fflush(out);
    pthread_mutex_unlock(&g_log_mu);
}
