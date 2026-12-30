#include "event/loop.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SS_MAX_EVENTS  256
#define SS_MAX_SIGNALS 8

typedef struct {
    int signo;
    ss_signal_cb cb;
    void *arg;
} ss_sig_entry_t;

typedef struct {
    ss_io_t *w;
    uint32_t events;
} coalesced_io_t;

#ifdef __linux__
/* ==================== Linux epoll + signalfd + eventfd backend (Debian 13) ==================== */
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>

struct ss_loop {
    int epfd;
    int sigfd;
    int wakefd;
    sigset_t sigmask;
    _Atomic bool running;
    uintptr_t next_timer_id;

    ss_sig_entry_t sigs[SS_MAX_SIGNALS];
    size_t sig_count;

    ss_timer_t **timer_heap;
    size_t timer_count;
    size_t timer_cap;
    ss_timer_t *cur_timers[SS_MAX_EVENTS];
    size_t cur_timer_count;

    coalesced_io_t cur_ios[SS_MAX_EVENTS];
    size_t cur_io_count;
};

static inline bool timer_less(const ss_timer_t *a, const ss_timer_t *b) {
    if (a->expires_ms != b->expires_ms) return a->expires_ms < b->expires_ms;
    return a->id < b->id;
}

static inline void timer_heap_swap(ss_loop_t *loop, size_t i, size_t j) {
    ss_timer_t *tmp = loop->timer_heap[i];
    loop->timer_heap[i] = loop->timer_heap[j];
    loop->timer_heap[j] = tmp;
    loop->timer_heap[i]->heap_idx = i;
    loop->timer_heap[j]->heap_idx = j;
}

static void timer_heap_sift_up(ss_loop_t *loop, size_t idx) {
    while (idx > 0) {
        size_t parent = (idx - 1) / 2;
        if (!timer_less(loop->timer_heap[idx], loop->timer_heap[parent])) break;
        timer_heap_swap(loop, idx, parent);
        idx = parent;
    }
}

static void timer_heap_sift_down(ss_loop_t *loop, size_t idx) {
    for (;;) {
        size_t left = idx * 2 + 1;
        size_t right = left + 1;
        size_t smallest = idx;
        if (left < loop->timer_count && timer_less(loop->timer_heap[left], loop->timer_heap[smallest])) {
            smallest = left;
        }
        if (right < loop->timer_count && timer_less(loop->timer_heap[right], loop->timer_heap[smallest])) {
            smallest = right;
        }
        if (smallest == idx) break;
        timer_heap_swap(loop, idx, smallest);
        idx = smallest;
    }
}

static int timer_heap_push(ss_loop_t *loop, ss_timer_t *t) {
    if (loop->timer_count == loop->timer_cap) {
        size_t new_cap = (loop->timer_cap == 0) ? 64 : (loop->timer_cap * 2);
        if (new_cap < loop->timer_cap) return -1;
        ss_timer_t **nb = (ss_timer_t **)realloc(loop->timer_heap, new_cap * sizeof(*nb));
        if (!nb) return -1;
        loop->timer_heap = nb;
        loop->timer_cap = new_cap;
    }
    size_t idx = loop->timer_count++;
    loop->timer_heap[idx] = t;
    t->heap_idx = idx;
    timer_heap_sift_up(loop, idx);
    return 0;
}

static void timer_heap_remove(ss_loop_t *loop, ss_timer_t *t) {
    size_t idx = t->heap_idx;
    if (idx >= loop->timer_count || loop->timer_heap[idx] != t) return;
    size_t last = --loop->timer_count;
    t->heap_idx = SIZE_MAX;
    if (idx == last) return;
    loop->timer_heap[idx] = loop->timer_heap[last];
    loop->timer_heap[idx]->heap_idx = idx;
    if (idx > 0 && timer_less(loop->timer_heap[idx], loop->timer_heap[(idx - 1) / 2])) {
        timer_heap_sift_up(loop, idx);
    } else {
        timer_heap_sift_down(loop, idx);
    }
}

static ss_timer_t *timer_heap_pop(ss_loop_t *loop) {
    if (loop->timer_count == 0) return NULL;
    ss_timer_t *top = loop->timer_heap[0];
    timer_heap_remove(loop, top);
    return top;
}

static uint32_t to_epoll_events(uint32_t ev) {
    uint32_t m = 0;
    if (ev & SS_EV_READ)  m |= EPOLLIN | EPOLLRDHUP;
    if (ev & SS_EV_WRITE) m |= EPOLLOUT;
    return m;
}

ss_loop_t *ss_loop_create(void) {
    signal(SIGPIPE, SIG_IGN);
    ss_loop_t *loop = (ss_loop_t *)calloc(1, sizeof(*loop));
    if (!loop) return NULL;
    loop->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (loop->epfd < 0) {
        free(loop);
        return NULL;
    }
    loop->sigfd = -1;
    loop->wakefd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (loop->wakefd >= 0) {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.ptr = &loop->wakefd; /* sentinel pointer */
        if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, loop->wakefd, &ev) < 0) {
            close(loop->wakefd);
            loop->wakefd = -1;
        }
    }
    sigemptyset(&loop->sigmask);
    loop->next_timer_id = 1;
    return loop;
}

void ss_loop_destroy(ss_loop_t *loop) {
    if (!loop) return;
    free(loop->timer_heap);
    loop->timer_heap = NULL;
    loop->timer_count = 0;
    loop->timer_cap = 0;
    if (loop->wakefd >= 0) close(loop->wakefd);
    if (loop->sigfd >= 0) close(loop->sigfd);
    if (loop->epfd >= 0) close(loop->epfd);
    free(loop);
}

void ss_loop_stop(ss_loop_t *loop) {
    if (!loop) return;
    atomic_store_explicit(&loop->running, false, memory_order_release);
    if (loop->wakefd >= 0) {
        uint64_t one = 1;
        ssize_t unused = write(loop->wakefd, &one, sizeof(one));
        (void)unused;
    }
}

int ss_io_start(ss_loop_t *loop, ss_io_t *w, int fd, uint32_t events, ss_io_cb cb, void *arg) {
    if (!loop || !w || fd < 0 || !cb) return -1;
    memset(w, 0, sizeof(*w));
    w->fd = fd;
    w->cb = cb;
    w->arg = arg;
    w->events = events;
    w->active = true;
    w->in_epoll = false;

    if (events != SS_EV_NONE) {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = to_epoll_events(events);
        ev.data.ptr = w;
        if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
            w->active = false;
            w->fd = -1;
            return -1;
        }
        w->in_epoll = true;
    }
    return 0;
}

int ss_io_mod(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    if (!loop || !w || !w->active || w->fd < 0) return -1;
    if (w->events == events) return 0;

    if (events == SS_EV_NONE) {
        /* Remove from epoll when neither READ nor WRITE is requested so kernel-always-on
         * EPOLLHUP/EPOLLERR cannot trigger a 100% CPU busy spin on paused/half-closed fds. */
        if (w->in_epoll) {
            epoll_ctl(loop->epfd, EPOLL_CTL_DEL, w->fd, NULL);
            w->in_epoll = false;
        }
        w->events = SS_EV_NONE;
        return 0;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = to_epoll_events(events);
    ev.data.ptr = w;
    int op = w->in_epoll ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
    if (epoll_ctl(loop->epfd, op, w->fd, &ev) < 0) {
        if (op == EPOLL_CTL_MOD && errno == ENOENT) {
            if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, w->fd, &ev) < 0) {
                return -1;
            }
        } else if (errno != ENOENT && errno != EBADF) {
            return -1;
        }
    }
    w->in_epoll = true;
    w->events = events;
    return 0;
}

void ss_io_stop(ss_loop_t *loop, ss_io_t *w) {
    if (!loop || !w) return;
    for (size_t i = 0; i < loop->cur_io_count; i++) {
        if (loop->cur_ios[i].w == w) loop->cur_ios[i].w = NULL;
    }
    if (!w->active) return;
    if (w->fd >= 0 && w->in_epoll) {
        epoll_ctl(loop->epfd, EPOLL_CTL_DEL, w->fd, NULL);
    }
    w->events = SS_EV_NONE;
    w->in_epoll = false;
    w->active = false;
    w->fd = -1;
}

int ss_timer_start(ss_loop_t *loop, ss_timer_t *t, uint64_t interval_ms, bool repeat, ss_timer_cb cb, void *arg) {
    if (!loop || !t || !cb) return -1;
    if (t->active) ss_timer_stop(loop, t);
    memset(t, 0, sizeof(*t));
    t->id = loop->next_timer_id++;
    t->interval_ms = interval_ms;
    t->expires_ms = ss_now_ms() + interval_ms;
    t->repeat = repeat;
    t->cb = cb;
    t->arg = arg;
    t->active = true;
    t->heap_idx = SIZE_MAX;
    if (timer_heap_push(loop, t) != 0) {
        t->active = false;
        return -1;
    }
    return 0;
}

void ss_timer_stop(ss_loop_t *loop, ss_timer_t *t) {
    if (!loop || !t) return;
    for (size_t i = 0; i < loop->cur_timer_count; i++) {
        if (loop->cur_timers[i] == t) loop->cur_timers[i] = NULL;
    }
    if (!t->active) return;
    if (t->heap_idx != SIZE_MAX) {
        timer_heap_remove(loop, t);
    }
    t->active = false;
}

int ss_loop_on_signal(ss_loop_t *loop, int signo, ss_signal_cb cb, void *arg) {
    if (!loop || !cb || loop->sig_count >= SS_MAX_SIGNALS) return -1;
    sigaddset(&loop->sigmask, signo);
    if (sigprocmask(SIG_BLOCK, &loop->sigmask, NULL) < 0) return -1;

    if (loop->sigfd < 0) {
        loop->sigfd = signalfd(-1, &loop->sigmask, SFD_NONBLOCK | SFD_CLOEXEC);
        if (loop->sigfd < 0) return -1;
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.ptr = &loop->sigfd; /* sentinel pointer */
        if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, loop->sigfd, &ev) < 0) {
            close(loop->sigfd);
            loop->sigfd = -1;
            return -1;
        }
    } else {
        if (signalfd(loop->sigfd, &loop->sigmask, SFD_NONBLOCK | SFD_CLOEXEC) < 0) return -1;
    }

    loop->sigs[loop->sig_count].signo = signo;
    loop->sigs[loop->sig_count].cb = cb;
    loop->sigs[loop->sig_count].arg = arg;
    loop->sig_count++;
    return 0;
}

static int compute_epoll_timeout_ms(const ss_loop_t *loop) {
    if (loop->timer_count == 0) {
        return (loop->wakefd >= 0) ? -1 : 500;
    }
    uint64_t now = ss_now_ms();
    const ss_timer_t *earliest = loop->timer_heap[0];
    if (earliest->expires_ms <= now) return 0;
    uint64_t rem = earliest->expires_ms - now;
    return (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
}

int ss_loop_run(ss_loop_t *loop) {
    if (!loop) return -1;
    atomic_store_explicit(&loop->running, true, memory_order_release);
    struct epoll_event events[SS_MAX_EVENTS];

    while (atomic_load_explicit(&loop->running, memory_order_acquire)) {
        int timeout_ms = compute_epoll_timeout_ms(loop);
        int nev = epoll_wait(loop->epfd, events, SS_MAX_EVENTS, timeout_ms);
        if (nev < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        bool got_signal = false;
        loop->cur_io_count = 0;
        for (int i = 0; i < nev; i++) {
            if (events[i].data.ptr == &loop->wakefd) {
                uint64_t v = 0;
                while (read(loop->wakefd, &v, sizeof(v)) > 0) {}
                continue;
            }
            if (events[i].data.ptr == &loop->sigfd) {
                got_signal = true;
                continue;
            }
            ss_io_t *w = (ss_io_t *)events[i].data.ptr;
            if (!w || !w->active) continue;
            uint32_t ev_mask = 0;
            if (events[i].events & EPOLLIN)    ev_mask |= SS_EV_READ;
            if (events[i].events & EPOLLOUT)   ev_mask |= SS_EV_WRITE;
            if (events[i].events & (EPOLLRDHUP | EPOLLHUP)) ev_mask |= SS_EV_EOF;
            if (events[i].events & EPOLLERR)   ev_mask |= SS_EV_ERROR;
            loop->cur_ios[loop->cur_io_count].w = w;
            loop->cur_ios[loop->cur_io_count].events = ev_mask;
            loop->cur_io_count++;
        }

        if (got_signal && loop->sigfd >= 0) {
            struct signalfd_siginfo si;
            while (read(loop->sigfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                int signo = (int)si.ssi_signo;
                for (size_t s = 0; s < loop->sig_count && atomic_load_explicit(&loop->running, memory_order_acquire); s++) {
                    if (loop->sigs[s].signo == signo && loop->sigs[s].cb) {
                        loop->sigs[s].cb(loop, signo, loop->sigs[s].arg);
                    }
                }
            }
        }

        /* Collect & dispatch expired timers from min-heap in O(k log T) */
        uint64_t now = ss_now_ms();
        loop->cur_timer_count = 0;
        while (loop->timer_count > 0 &&
               loop->timer_heap[0]->expires_ms <= now &&
               loop->cur_timer_count < SS_MAX_EVENTS) {
            loop->cur_timers[loop->cur_timer_count++] = timer_heap_pop(loop);
        }
        size_t ti = 0;
        for (; ti < loop->cur_timer_count && atomic_load_explicit(&loop->running, memory_order_acquire); ti++) {
            ss_timer_t *t = loop->cur_timers[ti];
            loop->cur_timers[ti] = NULL;
            if (t && t->active && t->cb) {
                if (t->repeat) {
                    t->expires_ms = ss_now_ms() + t->interval_ms;
                    if (timer_heap_push(loop, t) != 0) {
                        t->active = false;
                    }
                } else {
                    t->active = false;
                }
                t->cb(loop, t);
            }
        }
        /* Re-insert any popped timers that were not dispatched due to ss_loop_stop() */
        for (; ti < loop->cur_timer_count; ti++) {
            ss_timer_t *t = loop->cur_timers[ti];
            loop->cur_timers[ti] = NULL;
            if (t && t->active && t->heap_idx == SIZE_MAX) {
                if (timer_heap_push(loop, t) != 0) {
                    t->active = false;
                }
            }
        }

        /* Dispatch IO callbacks */
        for (size_t j = 0; j < loop->cur_io_count && atomic_load_explicit(&loop->running, memory_order_acquire); j++) {
            ss_io_t *w = loop->cur_ios[j].w;
            uint32_t ev_mask = loop->cur_ios[j].events;
            loop->cur_ios[j].w = NULL;
            if (w && w->active && w->cb) {
                w->cb(loop, w, ev_mask);
            }
        }

        loop->cur_timer_count = 0;
        loop->cur_io_count = 0;
    }
    return 0;
}

#else
/* ==================== macOS / BSD kqueue backend ==================== */
#include <sys/event.h>
#include <sys/time.h>

struct ss_loop {
    int kq;
    _Atomic bool running;
    uintptr_t next_timer_id;
    ss_sig_entry_t sigs[SS_MAX_SIGNALS];
    size_t sig_count;

    ss_timer_t *cur_timers[SS_MAX_EVENTS];
    size_t cur_timer_count;
    coalesced_io_t cur_ios[SS_MAX_EVENTS];
    size_t cur_io_count;
};

ss_loop_t *ss_loop_create(void) {
    signal(SIGPIPE, SIG_IGN);
    ss_loop_t *loop = (ss_loop_t *)calloc(1, sizeof(*loop));
    if (!loop) return NULL;
    loop->kq = kqueue();
    if (loop->kq < 0) {
        free(loop);
        return NULL;
    }
    ss_set_cloexec(loop->kq);
    loop->next_timer_id = 1;
    return loop;
}

void ss_loop_destroy(ss_loop_t *loop) {
    if (!loop) return;
    if (loop->kq >= 0) close(loop->kq);
    free(loop);
}

void ss_loop_stop(ss_loop_t *loop) {
    if (loop) atomic_store_explicit(&loop->running, false, memory_order_release);
}

int ss_io_start(ss_loop_t *loop, ss_io_t *w, int fd, uint32_t events, ss_io_cb cb, void *arg) {
    if (!loop || !w || fd < 0 || !cb) return -1;
    memset(w, 0, sizeof(*w));
    w->fd = fd;
    w->cb = cb;
    w->arg = arg;
    w->active = true;
    return ss_io_mod(loop, w, events);
}

int ss_io_mod(ss_loop_t *loop, ss_io_t *w, uint32_t events) {
    if (!loop || !w || !w->active || w->fd < 0) return -1;
    struct kevent changes[2];
    int n = 0;
    uint32_t cur = w->events;
    if ((events & SS_EV_READ) && !(cur & SS_EV_READ)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, w);
    } else if (!(events & SS_EV_READ) && (cur & SS_EV_READ)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }
    if ((events & SS_EV_WRITE) && !(cur & SS_EV_WRITE)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, w);
    } else if (!(events & SS_EV_WRITE) && (cur & SS_EV_WRITE)) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }
    if (n > 0 && kevent(loop->kq, changes, n, NULL, 0, NULL) < 0) {
        if (errno != ENOENT && errno != EBADF) return -1;
    }
    w->events = events;
    return 0;
}

void ss_io_stop(ss_loop_t *loop, ss_io_t *w) {
    if (!loop || !w) return;
    for (size_t i = 0; i < loop->cur_io_count; i++) {
        if (loop->cur_ios[i].w == w) loop->cur_ios[i].w = NULL;
    }
    if (!w->active) return;
    struct kevent changes[2];
    int n = 0;
    if (w->events & SS_EV_READ) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }
    if (w->events & SS_EV_WRITE) {
        EV_SET(&changes[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }
    if (n > 0 && w->fd >= 0) kevent(loop->kq, changes, n, NULL, 0, NULL);
    w->events = SS_EV_NONE;
    w->active = false;
    w->fd = -1;
}

int ss_timer_start(ss_loop_t *loop, ss_timer_t *t, uint64_t interval_ms, bool repeat, ss_timer_cb cb, void *arg) {
    if (!loop || !t || !cb) return -1;
    if (t->active) ss_timer_stop(loop, t);
    memset(t, 0, sizeof(*t));
    t->id = loop->next_timer_id++;
    t->interval_ms = interval_ms;
    t->repeat = repeat;
    t->cb = cb;
    t->arg = arg;
    t->active = true;

    struct kevent ev;
    uint16_t flags = EV_ADD | EV_ENABLE | (repeat ? 0 : EV_ONESHOT);
    EV_SET(&ev, t->id, EVFILT_TIMER, flags, 0, (intptr_t)interval_ms, t);
    if (kevent(loop->kq, &ev, 1, NULL, 0, NULL) < 0) {
        t->active = false;
        return -1;
    }
    return 0;
}

void ss_timer_stop(ss_loop_t *loop, ss_timer_t *t) {
    if (!loop || !t) return;
    for (size_t i = 0; i < loop->cur_timer_count; i++) {
        if (loop->cur_timers[i] == t) loop->cur_timers[i] = NULL;
    }
    if (!t->active) return;
    struct kevent ev;
    EV_SET(&ev, t->id, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
    kevent(loop->kq, &ev, 1, NULL, 0, NULL);
    t->active = false;
}

int ss_loop_on_signal(ss_loop_t *loop, int signo, ss_signal_cb cb, void *arg) {
    if (!loop || !cb || loop->sig_count >= SS_MAX_SIGNALS) return -1;
    signal(signo, SIG_IGN);
    struct kevent ev;
    EV_SET(&ev, (uintptr_t)signo, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);
    if (kevent(loop->kq, &ev, 1, NULL, 0, NULL) < 0) return -1;
    loop->sigs[loop->sig_count].signo = signo;
    loop->sigs[loop->sig_count].cb = cb;
    loop->sigs[loop->sig_count].arg = arg;
    loop->sig_count++;
    return 0;
}

int ss_loop_run(ss_loop_t *loop) {
    if (!loop) return -1;
    atomic_store_explicit(&loop->running, true, memory_order_release);
    struct kevent events[SS_MAX_EVENTS];

    while (atomic_load_explicit(&loop->running, memory_order_acquire)) {
        struct timespec timeout = { .tv_sec = 0, .tv_nsec = 500000000L };
        int nev = kevent(loop->kq, NULL, 0, events, SS_MAX_EVENTS, &timeout);
        if (nev < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        int pending_sigs[SS_MAX_EVENTS];
        size_t pending_sig_count = 0;
        loop->cur_timer_count = 0;
        loop->cur_io_count = 0;

        for (int i = 0; i < nev; i++) {
            struct kevent *kev = &events[i];
            if (kev->filter == EVFILT_SIGNAL) {
                pending_sigs[pending_sig_count++] = (int)kev->ident;
            } else if (kev->filter == EVFILT_TIMER) {
                ss_timer_t *t = (ss_timer_t *)kev->udata;
                if (t && t->active) loop->cur_timers[loop->cur_timer_count++] = t;
            } else if (kev->filter == EVFILT_READ || kev->filter == EVFILT_WRITE) {
                ss_io_t *w = (ss_io_t *)kev->udata;
                if (!w || !w->active) continue;
                uint32_t ev_mask = (kev->filter == EVFILT_READ) ? SS_EV_READ : SS_EV_WRITE;
                if (kev->flags & EV_EOF)   ev_mask |= SS_EV_EOF;
                if (kev->flags & EV_ERROR) ev_mask |= SS_EV_ERROR;
                bool merged = false;
                for (size_t j = 0; j < loop->cur_io_count; j++) {
                    if (loop->cur_ios[j].w == w) {
                        loop->cur_ios[j].events |= ev_mask;
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    loop->cur_ios[loop->cur_io_count].w = w;
                    loop->cur_ios[loop->cur_io_count].events = ev_mask;
                    loop->cur_io_count++;
                }
            }
        }

        for (size_t i = 0; i < pending_sig_count && atomic_load_explicit(&loop->running, memory_order_acquire); i++) {
            int signo = pending_sigs[i];
            for (size_t s = 0; s < loop->sig_count; s++) {
                if (loop->sigs[s].signo == signo && loop->sigs[s].cb) {
                    loop->sigs[s].cb(loop, signo, loop->sigs[s].arg);
                }
            }
        }
        for (size_t i = 0; i < loop->cur_timer_count && atomic_load_explicit(&loop->running, memory_order_acquire); i++) {
            ss_timer_t *t = loop->cur_timers[i];
            loop->cur_timers[i] = NULL;
            if (t && t->active && t->cb) {
                if (!t->repeat) t->active = false;
                t->cb(loop, t);
            }
        }
        for (size_t j = 0; j < loop->cur_io_count && atomic_load_explicit(&loop->running, memory_order_acquire); j++) {
            ss_io_t *w = loop->cur_ios[j].w;
            uint32_t ev_mask = loop->cur_ios[j].events;
            loop->cur_ios[j].w = NULL;
            if (w && w->active && w->cb) w->cb(loop, w, ev_mask);
        }

        loop->cur_timer_count = 0;
        loop->cur_io_count = 0;
    }
    return 0;
}
#endif
