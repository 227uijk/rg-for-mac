#include "minieap_common.h"
#include "linkedlist.h"
#include "logging.h"
#include "misc.h"
#include "sched_alarm.h"

#include <limits.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>

typedef struct _alarm_event {
    int remaining;
    int id;
    int marked_delete;
    void (*func)(void*);
    void* user;
} ALARM_EVENT;

static LIST_ELEMENT* g_alarm_list = NULL;
static LIST_ELEMENT* g_alarm_list_add_temp = NULL;
static int g_last_id = 0;
static int g_ringing = 0;
static int g_last_set_time = 0;

#ifdef DEBUG
static void print_list(LIST_ELEMENT** list) {
    ALARM_EVENT* elem;
    LIST_ELEMENT** ref = list;
    while (*ref) {
        PR_DBG("List print: node at %p", *ref);
        PR_DBG("    next at %p", (*ref)->next);
        PR_DBG("    content at %p", (*ref)->content);
        elem = (*ref)->content;
        PR_DBG("    remain %d", elem->remaining);
        PR_DBG("    id %d", elem->id);
        PR_DBG("    marked delete %d", elem->marked_delete);
        PR_DBG("    func %p", elem->func);
        PR_DBG("    user %p", elem->user);
        ref = &(*ref)->next;
    }
    PR_DBG("List print end.");
}
#endif

static void set_alarm(int time) {
    if (time <= 0) {
        alarm(0);
        g_last_set_time = 0;
        return;
    }
    alarm((unsigned int)time);
    g_last_set_time = time;
}

static int find_min_remaining(LIST_ELEMENT* list) {
    LIST_ELEMENT* _curr;
    int _min = INT_MAX;

    for (_curr = list; _curr; _curr = _curr->next) {
#define CURR ((ALARM_EVENT*)_curr->content)
        if (!CURR->marked_delete && CURR->remaining > 0 && CURR->remaining < _min) {
            _min = CURR->remaining;
        }
#undef CURR
    }
    return _min == INT_MAX ? 0 : _min;
}

static void update_remaining_single(void* alarm_event, void* secs) {
#define EVENT ((ALARM_EVENT*)alarm_event)
    if (!EVENT->marked_delete) {
        EVENT->remaining -= *(int*)secs;
    }
}

static void update_remaining_clamped(void* alarm_event, void* secs) {
    if (!EVENT->marked_delete) {
        EVENT->remaining -= *(int*)secs;
        if (EVENT->remaining <= 0) {
            EVENT->remaining = 1;
        }
    }
}

static void fire_single(void* alarm_event, void* unused) {
    (void)unused;
    if (!EVENT->marked_delete && EVENT->remaining <= 0) {
        EVENT->func(EVENT->user);
    }
}

/* cmpfunc: 0 = match (should be cleaned / not valid), other = unmatch */
static int alarm_valid_cmpfunc(void* unused, void* alarm_event) {
    (void)unused;
    return EVENT->remaining > 0 && EVENT->marked_delete == FALSE;
}

void alarm_sig_handler(int sig) {
    (void)sig;
    g_ringing = TRUE;
#ifdef DEBUG
    PR_DBG("RING!");
    print_list(&g_alarm_list);
#endif

    /* We need to avoid manipulating the alarm list during traverse, so
     * 1. Update all the remaining time fields before calling user func
     *    to make sure schedule_alarm works.
     * 2. Call user func, and prevent removing/adding nodes during this process.
     *    This will ensure the list's integrity during traversing.
     * 3. Apply deletion / insertion, clean up expired alarms.
     */
    int elapsed = g_last_set_time;
    g_last_set_time = 0;
    list_traverse(g_alarm_list, update_remaining_single, &elapsed);
    list_traverse(g_alarm_list, fire_single, NULL);

    /* Clean up expired and mark-as-delete alarms */
    remove_data(&g_alarm_list, NULL, alarm_valid_cmpfunc, TRUE);

    /* Append newly scheduled alarms (filtering out any cancelled while pending) */
    remove_data(&g_alarm_list_add_temp, NULL, alarm_valid_cmpfunc, TRUE);
    list_concat(&g_alarm_list, g_alarm_list_add_temp);
    /* Prepare for further new lists */
    g_alarm_list_add_temp = NULL;

    int _curr_remaining = find_min_remaining(g_alarm_list);
    set_alarm(_curr_remaining);

#ifdef DEBUG
    PR_DBG("RING END!");
    print_list(&g_alarm_list);
#endif
    g_ringing = FALSE;
}

RESULT sched_alarm_init(void) {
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
    set_alarm(0);
    list_destroy(&g_alarm_list, TRUE);
    list_destroy(&g_alarm_list_add_temp, TRUE);
    g_ringing = FALSE;
}

static void alarm_mark_as_delete_single(void* alarm_event, void* id) {
    if (EVENT->id == *(int*)id) {
        EVENT->marked_delete = TRUE;
    }
}

static int alarm_event_id_node_cmpfunc(void* id, void* node) {
    if (*(int*)id == ((ALARM_EVENT*)node)->id) {
        return 0;
    }
    return 1;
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

void unschedule_alarm(int id) {
    if (id <= 0) {
        return;
    }
    if (g_ringing) {
        list_traverse(g_alarm_list, alarm_mark_as_delete_single, &id);
        list_traverse(g_alarm_list_add_temp, alarm_mark_as_delete_single, &id);
#ifdef DEBUG
        PR_DBG("Marked event id = %d as deletion", id);
        print_list(&g_alarm_list);
#endif
    } else {
        sigset_t old_set;
        block_sigalrm(&old_set);
        if (sigalrm_is_pending()) {
            list_traverse(g_alarm_list, alarm_mark_as_delete_single, &id);
            list_traverse(g_alarm_list_add_temp, alarm_mark_as_delete_single, &id);
        } else {
            remove_data(&g_alarm_list, &id, alarm_event_id_node_cmpfunc, TRUE);
            remove_data(&g_alarm_list_add_temp, &id, alarm_event_id_node_cmpfunc, TRUE);
            if (g_alarm_list == NULL) {
                set_alarm(0);
            }
        }
        sigprocmask(SIG_SETMASK, &old_set, NULL);
#ifdef DEBUG
        PR_DBG("Removed event id = %d", id);
        print_list(&g_alarm_list);
#endif
    }
}

int schedule_alarm(int secs, void (*func)(void*), void* user) {
    if (func == NULL) {
        return -1;
    }
    if (secs <= 0) {
        secs = 1;
    }

    ALARM_EVENT* _event = (ALARM_EVENT*)malloc(sizeof(ALARM_EVENT));
    if (_event == NULL) {
        PR_ERR("无法为闹钟事件分配内存");
        return -1;
    }
    _event->remaining = secs;
    _event->id = ++g_last_id;
    _event->func = func;
    _event->user = user;
    _event->marked_delete = FALSE;

    if (g_ringing) {
        /* It's ringing. Do not reset alarm here. The signal handler will do this */
        insert_data(&g_alarm_list_add_temp, _event);
#ifdef DEBUG
        PR_DBG("Pending new alarm event insertion");
        print_list(&g_alarm_list_add_temp);
#endif
    } else {
        sigset_t old_set;
        block_sigalrm(&old_set);
        if (sigalrm_is_pending()) {
            /* A SIGALRM is already queued; let the handler process existing alarms
             * first and then splice this new alarm in with its full duration. */
            insert_data(&g_alarm_list_add_temp, _event);
        } else {
            unsigned int _curr_remaining = alarm(0);
            if (g_last_set_time > 0 && _curr_remaining <= (unsigned int)g_last_set_time) {
                int elapsed = g_last_set_time - (int)_curr_remaining;
                if (elapsed > 0) {
                    list_traverse(g_alarm_list, update_remaining_clamped, &elapsed);
                }
            }
            insert_data(&g_alarm_list, _event);
            set_alarm(find_min_remaining(g_alarm_list));
        }
        sigprocmask(SIG_SETMASK, &old_set, NULL);
#ifdef DEBUG
        PR_DBG("New alarm event added");
        print_list(&g_alarm_list);
#endif
    }
    return _event->id;
}
