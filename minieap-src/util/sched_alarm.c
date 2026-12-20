#include "minieap_common.h"
#include "logging.h"
#include "sched_alarm.h"

#include <limits.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#define MAX_ALARMS 32

typedef struct _alarm_event {
    int in_use;
    int pending_add;
    int remaining;
    int id;
    int marked_delete;
    void (*func)(void*);
    void* user;
} ALARM_EVENT;

/* Fixed-size table so schedule_alarm/unschedule_alarm/alarm_sig_handler never
 * touch malloc/free inside SIGALRM (avoids macOS libmalloc self-deadlock). */
static ALARM_EVENT g_alarms[MAX_ALARMS];
static int g_last_id = 0;
static volatile sig_atomic_t g_ringing = 0;
static int g_last_set_time = 0;

static void set_alarm(int time) {
    if (time <= 0) {
        alarm(0);
        g_last_set_time = 0;
        return;
    }
    alarm((unsigned int)time);
    g_last_set_time = time;
}

static int find_min_remaining(void) {
    int min_rem = INT_MAX;
    for (int i = 0; i < MAX_ALARMS; ++i) {
        if (g_alarms[i].in_use && !g_alarms[i].pending_add && !g_alarms[i].marked_delete
                && g_alarms[i].remaining > 0 && g_alarms[i].remaining < min_rem) {
            min_rem = g_alarms[i].remaining;
        }
    }
    return min_rem == INT_MAX ? 0 : min_rem;
}

static int find_free_slot(void) {
    for (int i = 0; i < MAX_ALARMS; ++i) {
        if (!g_alarms[i].in_use) {
            return i;
        }
    }
    return -1;
}

static void block_sigalrm(sigset_t* old_set) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, old_set);
}

static int sigalrm_is_pending(void) {
    sigset_t pending;
    sigemptyset(&pending);
    return sigpending(&pending) == 0 && sigismember(&pending, SIGALRM) == 1;
}

void alarm_sig_handler(int sig) {
    (void)sig;
    g_ringing = 1;

    int elapsed = g_last_set_time;
    g_last_set_time = 0;

    for (int i = 0; i < MAX_ALARMS; ++i) {
        if (g_alarms[i].in_use && !g_alarms[i].pending_add && !g_alarms[i].marked_delete) {
            g_alarms[i].remaining -= elapsed;
        }
    }

    for (int i = 0; i < MAX_ALARMS; ++i) {
        if (g_alarms[i].in_use && !g_alarms[i].pending_add
                && !g_alarms[i].marked_delete && g_alarms[i].remaining <= 0) {
            void (*cb)(void*) = g_alarms[i].func;
            void* arg = g_alarms[i].user;
            g_alarms[i].marked_delete = 1;
            if (cb != NULL) {
                cb(arg);
            }
        }
    }

    for (int i = 0; i < MAX_ALARMS; ++i) {
        if (!g_alarms[i].in_use) {
            continue;
        }
        if (g_alarms[i].marked_delete || (!g_alarms[i].pending_add && g_alarms[i].remaining <= 0)) {
            g_alarms[i].in_use = 0;
            g_alarms[i].pending_add = 0;
            g_alarms[i].marked_delete = 0;
        } else if (g_alarms[i].pending_add) {
            g_alarms[i].pending_add = 0;
        }
    }

    set_alarm(find_min_remaining());
    g_ringing = 0;
}

RESULT sched_alarm_init(void) {
    memset(g_alarms, 0, sizeof(g_alarms));
    g_last_id = 0;
    g_ringing = 0;
    g_last_set_time = 0;

    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGALRM);
    sigprocmask(SIG_UNBLOCK, &unblock, NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = alarm_sig_handler;
    sigemptyset(&sa.sa_mask);
    /* Omit SA_RESTART so a pending capture read returns promptly to the main loop. */
    sa.sa_flags = 0;
    if (sigaction(SIGALRM, &sa, NULL) < 0) {
        signal(SIGALRM, alarm_sig_handler);
    }
    return SUCCESS;
}

void sched_alarm_destroy(void) {
    sigset_t old_set;
    block_sigalrm(&old_set);
    set_alarm(0);
    memset(g_alarms, 0, sizeof(g_alarms));
    g_ringing = 0;
    sigprocmask(SIG_SETMASK, &old_set, NULL);
}

void unschedule_alarm(int id) {
    if (id <= 0) {
        return;
    }
    if (g_ringing) {
        for (int i = 0; i < MAX_ALARMS; ++i) {
            if (g_alarms[i].in_use && g_alarms[i].id == id) {
                g_alarms[i].marked_delete = 1;
            }
        }
        return;
    }

    sigset_t old_set;
    block_sigalrm(&old_set);
    int pending = sigalrm_is_pending();
    for (int i = 0; i < MAX_ALARMS; ++i) {
        if (g_alarms[i].in_use && g_alarms[i].id == id) {
            if (pending) {
                g_alarms[i].marked_delete = 1;
            } else {
                g_alarms[i].in_use = 0;
                g_alarms[i].pending_add = 0;
                g_alarms[i].marked_delete = 0;
            }
        }
    }
    if (!pending && find_min_remaining() == 0) {
        set_alarm(0);
    }
    sigprocmask(SIG_SETMASK, &old_set, NULL);
}

int schedule_alarm(int secs, void (*func)(void*), void* user) {
    if (func == NULL) {
        return -1;
    }
    if (secs <= 0) {
        secs = 1;
    }

    if (g_ringing) {
        int slot = find_free_slot();
        if (slot < 0) {
            return -1;
        }
        int id = ++g_last_id;
        g_alarms[slot].in_use = 1;
        g_alarms[slot].pending_add = 1;
        g_alarms[slot].remaining = secs;
        g_alarms[slot].id = id;
        g_alarms[slot].marked_delete = 0;
        g_alarms[slot].func = func;
        g_alarms[slot].user = user;
        return id;
    }

    sigset_t old_set;
    block_sigalrm(&old_set);
    int slot = find_free_slot();
    if (slot < 0) {
        sigprocmask(SIG_SETMASK, &old_set, NULL);
        PR_ERR("闹钟队列已满，无法添加定时事件");
        return -1;
    }

    int id = ++g_last_id;
    int pending = sigalrm_is_pending();
    if (!pending) {
        unsigned int curr_remaining = alarm(0);
        if (g_last_set_time > 0 && curr_remaining <= (unsigned int)g_last_set_time) {
            int elapsed = g_last_set_time - (int)curr_remaining;
            if (elapsed > 0) {
                for (int i = 0; i < MAX_ALARMS; ++i) {
                    if (g_alarms[i].in_use && !g_alarms[i].pending_add && !g_alarms[i].marked_delete) {
                        g_alarms[i].remaining -= elapsed;
                        if (g_alarms[i].remaining <= 0) {
                            g_alarms[i].remaining = 1;
                        }
                    }
                }
            }
        }
    }

    g_alarms[slot].in_use = 1;
    g_alarms[slot].pending_add = pending ? 1 : 0;
    g_alarms[slot].remaining = secs;
    g_alarms[slot].id = id;
    g_alarms[slot].marked_delete = 0;
    g_alarms[slot].func = func;
    g_alarms[slot].user = user;

    if (!pending) {
        set_alarm(find_min_remaining());
    }
    sigprocmask(SIG_SETMASK, &old_set, NULL);
    return id;
}
