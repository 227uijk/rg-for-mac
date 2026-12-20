#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#include "logging.h"
#include "sched_alarm.h"

void print_log(const char *level, const char *func, const char *format, ...) {
    (void)level;
    (void)func;
    (void)format;
}

void print_log_raw(const char *format, ...) {
    (void)format;
}

static volatile sig_atomic_t g_first_fired = 0;
static volatile sig_atomic_t g_second_fired = 0;
static volatile sig_atomic_t g_cancelled_fired = 0;
static int g_id_to_cancel = 0;

static void on_first(void *user) {
    (void)user;
    g_first_fired++;
    if (g_id_to_cancel > 0) {
        unschedule_alarm(g_id_to_cancel);
        g_id_to_cancel = 0;
    }
}

static void on_second(void *user) {
    (void)user;
    g_second_fired++;
}

static void on_cancelled(void *user) {
    (void)user;
    g_cancelled_fired++;
}

static void wait_until(volatile sig_atomic_t *flag, int target, int max_secs) {
    time_t start = time(NULL);
    while (*flag < target && (time(NULL) - start) < max_secs) {
        usleep(50 * 1000);
    }
}

static volatile sig_atomic_t g_repeat_count = 0;

static void on_repeat(void *user) {
    (void)user;
    g_repeat_count++;
    if (g_repeat_count < 3) {
        schedule_alarm(1, on_repeat, NULL);
    }
}

int main(void) {
    // Test 0: sched_alarm_init() must unblock a pre-blocked SIGALRM (matching
    // macOS osascript "with administrator privileges" inherited signal mask).
    sigset_t pre_block;
    sigemptyset(&pre_block);
    sigaddset(&pre_block, SIGALRM);
    assert(sigprocmask(SIG_BLOCK, &pre_block, NULL) == 0);
    assert(sched_alarm_init() == SUCCESS);

    // Test 1: Same-tick callback cancelling a peer alarm must prevent the peer from firing.
    g_first_fired = 0;
    g_cancelled_fired = 0;
    int id1 = schedule_alarm(1, on_first, NULL);
    int id2 = schedule_alarm(1, on_cancelled, NULL);
    assert(id1 > 0 && id2 > 0);
    g_id_to_cancel = id2;

    wait_until(&g_first_fired, 1, 4);
    assert(g_first_fired == 1);
    assert(g_cancelled_fired == 0);
    // Queue is now empty, so no pending alarm should remain (not INT_MAX!).
    assert(alarm(0) == 0);

    // Test 2: Inserting a shorter alarm while a longer alarm has already elapsed
    // must subtract elapsed time from the longer alarm rather than stretching it.
    g_first_fired = 0;
    g_second_fired = 0;
    int long_id = schedule_alarm(3, on_second, NULL);
    assert(long_id > 0);
    sleep(1); // ~1s elapsed; long_id should now have ~2s left.
    int short_id = schedule_alarm(1, on_first, NULL);
    assert(short_id > 0);

    wait_until(&g_first_fired, 1, 3);
    assert(g_first_fired == 1);
    // Remaining for long_id should be ~1s (total ~3s), definitely firing within 3s.
    wait_until(&g_second_fired, 1, 3);
    assert(g_second_fired == 1);
    assert(alarm(0) == 0);

    // Test 3: Unscheduling an alarm outside the handler clears the OS timer when empty.
    int drop_id = schedule_alarm(10, on_cancelled, NULL);
    assert(drop_id > 0);
    unschedule_alarm(drop_id);
    assert(alarm(0) == 0);

    // Test 4: Self-rescheduling 1s alarm (like poll_control_requests) keeps firing cleanly.
    g_repeat_count = 0;
    assert(schedule_alarm(1, on_repeat, NULL) > 0);
    wait_until(&g_repeat_count, 3, 6);
    assert(g_repeat_count == 3);
    assert(alarm(0) == 0);

    sched_alarm_destroy();
    return 0;
}
