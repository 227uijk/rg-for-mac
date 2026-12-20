#include "eap_state_machine.h"
#include "packet_builder.h"
#include "packet_plugin.h"
#include "packet_util.h"
#include "config.h"
#include "if_impl.h"
#include "logging.h"
#include "packet_util.h"
#include "minieap_common.h"
#include "eth_frame.h"
#include "net_util.h"
#include "sched_alarm.h"
#include "pid_lock.h"

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

typedef struct _state_mach_priv {
    int state_last_count; // Number of timeouts occured in this state
    int auth_round; // Current authentication round
    int fail_count;
    int state_alarm_id;
    uint8_t local_mac[6];
    uint8_t server_mac[6];
    EAP_STATE state;
    ETH_EAP_FRAME* last_recv_frame;
    PACKET_BUILDER* packet_builder;
} STATE_MACH_PRIV;

static STATE_MACH_PRIV g_priv;

typedef struct _state_trans {
    EAP_STATE state;
    RESULT (*trans_func)(ETH_EAP_FRAME* frame);
} STATE_TRANSITION;

static RESULT trans_to_preparing(ETH_EAP_FRAME* frame);
static RESULT trans_to_start_sent(ETH_EAP_FRAME* frame);
static RESULT trans_to_identity_sent(ETH_EAP_FRAME* frame);
static RESULT trans_to_challenge_sent(ETH_EAP_FRAME* frame);
static RESULT trans_to_success(ETH_EAP_FRAME* frame);
static RESULT trans_to_failure(ETH_EAP_FRAME* frame);

static STATE_TRANSITION g_transition_table[] = {
    {EAP_STATE_UNKNOWN, NULL},
    {EAP_STATE_PREPARING, trans_to_preparing},
    {EAP_STATE_WAITING_FOR_CLIENT_START, NULL},
    {EAP_STATE_START_SENT, trans_to_start_sent},
    {EAP_STATE_WAITING_FOR_CLIENT_IDENTITY, NULL},
    {EAP_STATE_IDENTITY_SENT, trans_to_identity_sent},
    {EAP_STATE_WAITING_FOR_CLILENT_CHALLENGE, NULL},
    {EAP_STATE_CHALLENGE_SENT, trans_to_challenge_sent},
    {EAP_STATE_SUCCESS, trans_to_success},
    {EAP_STATE_FAILURE, trans_to_failure},
};

static const uint8_t BCAST_ADDR[6] = {0x01,0x80,0xc2,0x00,0x00,0x03};
static const uint8_t ETH_P_PAE_BYTES[2] = {0x88, 0x8e};

#define PRIV (&g_priv) // I like pointers!

static void disable_state_watchdog(void);
static int g_defer_online = 0;
static int g_force_dhcp_next = 0;

static void eap_state_machine_reset(void) {
    disable_state_watchdog();
    free_frame(&PRIV->last_recv_frame);
    PRIV->state_last_count = 0;
    PRIV->state = EAP_STATE_UNKNOWN; // If called by a transition func, this won't take effect
    PRIV->auth_round = 1;
    PRIV->fail_count = 0;
    g_defer_online = 0;
    memmove(PRIV->server_mac, BCAST_ADDR, sizeof(BCAST_ADDR));
}

RESULT eap_state_machine_init(void) {
    IF_IMPL* _if_impl = get_if_impl();
    char buf[IFNAMSIZ] = {0};

    _if_impl->get_ifname(_if_impl, buf, IFNAMSIZ);
    obtain_iface_mac(buf, PRIV->local_mac);

    eap_state_machine_reset();
    const char* force_dhcp = getenv("MINIEAP_FORCE_DHCP");
    g_force_dhcp_next = (force_dhcp != NULL && force_dhcp[0] == '1');

    PRIV->packet_builder = packet_builder_get();

    return PRIV->packet_builder == NULL ? FAILURE : SUCCESS;
}

void eap_state_machine_destroy(void) {
    packet_builder_destroy();
    PRIV->packet_builder = NULL;
    free_frame(&PRIV->last_recv_frame);
}

static inline void set_outgoing_eth_fields(PACKET_BUILDER* builder) {
    builder->set_eth_field(builder, FIELD_DST_MAC, PRIV->server_mac);
    builder->set_eth_field(builder, FIELD_SRC_MAC, PRIV->local_mac);
    builder->set_eth_field(builder, FIELD_ETH_PROTO, ETH_P_PAE_BYTES);
}

/*
 * Packet senders
 *
 * Build the general response, call plugins to modify it, and send it.
 */
static RESULT state_mach_send_identity_response(ETH_EAP_FRAME* request) {
    uint8_t _buf[FRAME_BUF_SIZE] = {0};
    ETH_EAP_FRAME _response;
    IF_IMPL* _if_impl = get_if_impl();

    set_outgoing_eth_fields(PRIV->packet_builder);
    PRIV->packet_builder->set_eap_fields(PRIV->packet_builder,
                                EAP_PACKET, EAP_RESPONSE,
                                IDENTITY, request->header->eap_hdr.id[0],
                                get_eap_config());
    _response.actual_len = PRIV->packet_builder->build_packet(PRIV->packet_builder, _buf);
    _response.buffer_len = FRAME_BUF_SIZE;
    _response.content = _buf;

    if (IS_FAIL(packet_plugin_prepare_frame(&_response))) {
        PR_ERR("插件在准备发送 Response-Identity 包时出现错误");
        return FAILURE;
    }
    if (IS_FAIL(_if_impl->send_frame(_if_impl, &_response))) {
        PR_ERR("发送 Response-Identity 包时出现错误");
        return FAILURE;
    }
    return SUCCESS;
}

static RESULT state_mach_send_challenge_response(ETH_EAP_FRAME* request) {
    uint8_t _buf[FRAME_BUF_SIZE] = {0};
    ETH_EAP_FRAME _response;
    IF_IMPL* _if_impl = get_if_impl();

    if (request == NULL || request->actual_len < sizeof(FRAME_HEADER) + 1 + MD5_CHALLENGE_DIGEST_SIZE) {
        PR_ERR("收到的 MD5-Challenge 帧长度不足");
        return FAILURE;
    }

    set_outgoing_eth_fields(PRIV->packet_builder);
    PRIV->packet_builder->set_eap_fields(PRIV->packet_builder,
                                EAP_PACKET, EAP_RESPONSE,
                                MD5_CHALLENGE, request->header->eap_hdr.id[0],
                                get_eap_config());
    PRIV->packet_builder->set_eap_md5_seed(PRIV->packet_builder,
                                request->content + sizeof(FRAME_HEADER) + 1, /* 1 = sizeof(MD5-Value-Size) */
                                MD5_CHALLENGE_DIGEST_SIZE);
    _response.actual_len = PRIV->packet_builder->build_packet(PRIV->packet_builder, _buf);
    _response.buffer_len = FRAME_BUF_SIZE;
    _response.content = _buf;

    if (IS_FAIL(packet_plugin_prepare_frame(&_response))) {
        PR_ERR("插件在准备发送 Response-MD5-Challenge 包时出现错误");
        return FAILURE;
    }
    if (IS_FAIL(_if_impl->send_frame(_if_impl, &_response))) {
        PR_ERR("发送 Response-MD5-Challenge 包时出现错误");
        return FAILURE;
    }
    return SUCCESS;
}

static RESULT state_mach_send_eapol_simple(EAPOL_TYPE eapol_type) {
    uint8_t _buf[FRAME_BUF_SIZE] = {0};
    ETH_EAP_FRAME _response;
    IF_IMPL* _if_impl = get_if_impl();

    set_outgoing_eth_fields(PRIV->packet_builder);
    PRIV->packet_builder->set_eap_fields(PRIV->packet_builder,
                                eapol_type, 0,
                                0, 0,
                                NULL);
    _response.actual_len = PRIV->packet_builder->build_packet(PRIV->packet_builder, _buf);
    _response.buffer_len = FRAME_BUF_SIZE;
    _response.content = _buf;

    if (IS_FAIL(packet_plugin_prepare_frame(&_response))) {
        PR_ERR("插件在准备发送 %s 包时出现错误", str_eapol_type(eapol_type));
        return FAILURE;
    }
    if (IS_FAIL(_if_impl->send_frame(_if_impl, &_response))) {
        PR_ERR("发送 %s 包时出现错误", str_eapol_type(eapol_type));
        return FAILURE;
    }
    return SUCCESS;
}

// Set for the duration of eap_state_machine_recv_handler(), which pcap_loop()
// invokes directly as its own callback. exit(EXIT_FAILURE) from deep inside
// that call chain (e.g. max-failures-exceeded) is still on pcap_loop's stack;
// sending another packet through the same pcap handle from there would
// re-enter libpcap and can hang. Skip the logoff in that one case rather than
// risk it - the server already knows something went wrong on that path anyway.
static int g_in_capture_callback = 0;

// switch_to_state(EAP_STATE_PREPARING) calls trans_to_preparing(), which itself
// recursively calls switch_to_state(EAP_STATE_START_SENT) before blocking in
// start_capture(). That inner call correctly sets PRIV->state to START_SENT,
// but once start_capture() returns (e.g. via our own pcap_breakloop() on
// shutdown) the OUTER call resumes and overwrites PRIV->state back to
// PREPARING - right before exit_handler() runs. So PRIV->state cannot be
// trusted to tell "did we ever send EAPOL-Start" at exit time; track it here
// instead, set once and never reset.
static int g_ever_sent_start = 0;

// Async-signal-safe request flags. Signal/alarm handlers only set a flag and
// call pcap_breakloop(); the main thread acts on them right after pcap_loop()
// returns, eliminating all re-entrant libpcap calls on macOS.
static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_stop_from_control_file = 0;
static volatile sig_atomic_t g_reauth_requested = 0;
static volatile sig_atomic_t g_reauth_dhcp_requested = 0;
static volatile sig_atomic_t g_restart_requested = 0;
static volatile sig_atomic_t g_watchdog_requested = 0;
static void (*volatile g_pending_cb)(void*) = NULL;
static void* volatile g_pending_cb_arg = NULL;

static void wake_capture_loop(void) {
    IF_IMPL* _if_impl = get_if_impl();
    if (_if_impl != NULL) {
        _if_impl->stop_capture(_if_impl);
    }
}

void eap_state_machine_request_stop(int from_control_file) {
    if (from_control_file) {
        g_stop_from_control_file = 1;
    }
    g_stop_requested = 1;
    wake_capture_loop();
}

void eap_state_machine_request_reauth(void) {
    g_reauth_requested = 1;
    wake_capture_loop();
}

void eap_state_machine_request_reauth_dhcp(void) {
    g_reauth_dhcp_requested = 1;
    g_reauth_requested = 1;
    wake_capture_loop();
}

void eap_state_machine_post_callback(void (*cb)(void*), void* arg) {
    g_pending_cb_arg = arg;
    g_pending_cb = cb;
    wake_capture_loop();
}

void eap_state_machine_defer_online(void) {
    g_defer_online = 1;
}

int eap_state_machine_consume_force_dhcp(void) {
    int v = g_force_dhcp_next;
    g_force_dhcp_next = 0;
    return v;
}

/*
 * Best-effort notification to the server that we are going away, so it does
 * not keep holding our session (and rejecting the next login attempt) until
 * its own idle timeout expires. Safe to call even if we never got past
 * EAPOL-Start, or if nothing was ever initialized.
 */
void eap_state_machine_send_logoff(void) {
    if (PRIV->packet_builder == NULL) {
        return; // Never initialized
    }
    if (!g_ever_sent_start) {
        return; // Never sent EAPOL-Start, nothing to log off
    }
    if (get_if_impl() == NULL) {
        return; // Interface never got selected/opened
    }
    if (g_in_capture_callback) {
        PR_WARN("跳过 EAPOL-Logoff：当前仍在抓包回调栈内，此时发送可能导致 libpcap 重入卡死");
        return;
    }
    PR_INFO("正在发送 EAPOL-Logoff 通知服务器下线");
    state_mach_send_eapol_simple(EAPOL_LOGOFF);
}

// A retry scheduled by a failure; kept so a success that arrives first (the
// server re-requesting identity on its own) can cancel it instead of letting it
// fire later and restart an auth that already went through.
static int g_retry_alarm_id = 0;

// Set between a requested re-auth's Logoff and its fresh Start, so the Failure
// some servers answer a Logoff with is not taken for a drop and retried twice.
static int g_reauth_pending = 0;

static RESULT state_mach_process_success(ETH_EAP_FRAME* frame) {
    PROG_CONFIG* _cfg = get_program_config();
    unschedule_alarm(g_retry_alarm_id);
    g_retry_alarm_id = 0;
    g_reauth_pending = 0; // A Success that lands inside the re-auth delay finishes it
    if (PRIV->auth_round == _cfg->auth_round) {
        if (g_defer_online) {
            g_defer_online = 0;
            PR_INFO("首次认证成功，等待二次认证完成");
            eap_state_machine_reset();
            return SUCCESS;
        }
        PR_INFO("认证成功");
        pid_lock_mark_online(); // Let outside supervisors know we are truly online now
        eap_state_machine_reset(); // Prepare for further use (e.g. re-auth after offline)
        return SUCCESS;
    } else {
        PR_INFO("第 %d 次认证成功，正在执行下一次认证", PRIV->auth_round);
        PRIV->fail_count = 0;
        packet_plugin_set_auth_round(++PRIV->auth_round);
        switch_to_state(EAP_STATE_START_SENT, frame); // Do not restart_auth or reset to keep auth_round
        return SUCCESS;
    }
}

static void restart_auth_alarm_cb(void* unused) {
    (void)unused;
    g_restart_requested = 1;
    wake_capture_loop();
}

static void perform_restart_auth(void) {
    // eap_state_machine_reset() zeroes fail_count, which used to mean every
    // retry started counting from 0 again and --max-fail could never trigger:
    // a wrong password kept retrying forever. Only a success clears it now.
    int _fail_count = PRIV->fail_count;
    g_retry_alarm_id = 0;
    g_reauth_pending = 0;
    eap_state_machine_reset();
    PRIV->fail_count = _fail_count;
    switch_to_state(EAP_STATE_START_SENT, NULL);
}

static void perform_reauth(int renew_dhcp) {
    if (PRIV->packet_builder == NULL) {
        return;
    }
    PR_INFO(renew_dhcp ? "收到修复重认证请求，正在下线、重新认证并刷新 DHCP"
                       : "收到重新认证请求，正在下线并重新认证");
    pid_lock_clear_online();
    disable_state_watchdog();
    unschedule_alarm(g_retry_alarm_id);
    g_retry_alarm_id = 0;
    g_restart_requested = 0;
    g_watchdog_requested = 0;
    g_pending_cb = NULL;
    g_pending_cb_arg = NULL;
    g_defer_online = 0;
    if (renew_dhcp) {
        g_force_dhcp_next = 1;
    }
    if (g_ever_sent_start) {
        state_mach_send_eapol_simple(EAPOL_LOGOFF);
    }
    PRIV->fail_count = 0; // A fresh attempt the user asked for, not another strike
    g_reauth_pending = 1;
    g_retry_alarm_id = schedule_alarm(2, restart_auth_alarm_cb, NULL);
}

static RESULT state_mach_process_failure(ETH_EAP_FRAME* frame) {
    PROG_CONFIG* _cfg = get_program_config();
    if (g_reauth_pending) {
        return SUCCESS; // Our own Logoff being acknowledged; the restart is already scheduled
    }
    if (PRIV->state == EAP_STATE_SUCCESS) {
        /* Server forced us offline, not auth failing */
        pid_lock_clear_online(); // No longer truly online, whether we retry or exit next
        if (_cfg->restart_on_logoff) {
            /* Wait for this state transition to FAILURE finish */
            PR_WARN("认证掉线，稍后将重新开始认证……");
            unschedule_alarm(g_retry_alarm_id);
            g_retry_alarm_id = schedule_alarm(1, restart_auth_alarm_cb, NULL);
        } else {
            PR_ERR("认证掉线，正在退出……");
            exit(EXIT_FAILURE);
        }
    } else {
        /* Fail during auth */
        PRIV->fail_count++;
        if (_cfg->max_failures > 0 && PRIV->fail_count >= _cfg->max_failures) {
            PR_ERR("认证失败 %d 次，已达到指定次数，正在退出……", PRIV->fail_count);
            exit(EXIT_FAILURE);
        } else {
            PR_WARN("认证失败 %d 次，将在 %d 秒或服务器请求后重试……", PRIV->fail_count, _cfg->wait_after_fail_secs);
            unschedule_alarm(g_retry_alarm_id);
            g_retry_alarm_id = schedule_alarm(_cfg->wait_after_fail_secs, restart_auth_alarm_cb, NULL);
        }
    }
    return SUCCESS;
}

/*
 * This is the first function that will be notified on arrival of new frames.
 *
 * Dispatch the frame to plugins (to update their internal state,
 * preparing to modify the upcoming response frame)
 * and switch to next state (to send response)
 */
void eap_state_machine_recv_handler(ETH_EAP_FRAME* frame) {
    if (frame == NULL || frame->content == NULL
            || frame->actual_len < sizeof(ETHERNET_HEADER) + sizeof(EAPOL_HEADER)) {
        return;
    }
    g_in_capture_callback = 1; // Left at 1 if a failure path below calls exit(); that's fine, see the flag's comment
    /* Keep a copy of the frame, since if_impl may not hold it */
    if (PRIV->last_recv_frame != NULL) {
        free_frame(&PRIV->last_recv_frame);
    }
    PRIV->last_recv_frame = frame_duplicate(frame);
    if (PRIV->last_recv_frame == NULL) {
        g_in_capture_callback = 0;
        return;
    }
    packet_plugin_on_frame_received(PRIV->last_recv_frame);

    EAPOL_TYPE _eapol_type = frame->header->eapol_hdr.type[0];
    if (_eapol_type == EAP_PACKET
            && frame->actual_len >= sizeof(ETHERNET_HEADER) + sizeof(EAPOL_HEADER) + 4) {
        /* We don't want to handle other types here */
        EAP_CODE _eap_code = frame->header->eap_hdr.code[0];

        switch (_eap_code) {
            case EAP_REQUEST:
                if (frame->actual_len < sizeof(FRAME_HEADER)) {
                    break;
                }
                /*
                 * Store server's MAC addr, do not use broadcast after.
                 */
                memmove(PRIV->server_mac, frame->header->eth_hdr.src_mac, 6);
                if (frame->header->eap_hdr.type[0] == IDENTITY) {
                    switch_to_state(EAP_STATE_IDENTITY_SENT, frame);
                } else if (frame->header->eap_hdr.type[0] == MD5_CHALLENGE) {
                    switch_to_state(EAP_STATE_CHALLENGE_SENT, frame);
                }
                break;
            case EAP_SUCCESS:
                switch_to_state(EAP_STATE_SUCCESS, frame);
                break;
            case EAP_FAILURE:
                switch_to_state(EAP_STATE_FAILURE, frame);
                break;
            default:
                break;
        }
    }
    g_in_capture_callback = 0;
}

#define CFG_STAGE_TIMEOUT ((get_program_config())->stage_timeout)
/*
 * Re-transmit the response to last frame, in case the authentication server
 * stops responding.
 */
static void reset_state_watchdog(void);
static void state_watchdog(void* unused) {
    (void)unused;
    g_watchdog_requested = 1;
    wake_capture_loop();
}

/*
 * Set a new watchdog for current state
 */
static void reset_state_watchdog(void) {
    unschedule_alarm(PRIV->state_alarm_id);
    PRIV->state_alarm_id = schedule_alarm(CFG_STAGE_TIMEOUT, state_watchdog, NULL);
}

static void disable_state_watchdog(void) {
    unschedule_alarm(PRIV->state_alarm_id);
    PRIV->state_alarm_id = 0;
}

/*
 * Sleep for `seconds` of monotonic time even when interrupted by 1s SIGALRM
 * control-request polling, but abort immediately if stop was requested.
 */
static void wait_monotonic_interruptible(int seconds) {
    struct timespec start, now, req;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (!g_stop_requested) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long elapsed_ns = (long long)(now.tv_sec - start.tv_sec) * 1000000000LL
                             + (long long)(now.tv_nsec - start.tv_nsec);
        long long remain_ns = (long long)seconds * 1000000000LL - elapsed_ns;
        if (remain_ns <= 0) {
            break;
        }
        req.tv_sec = (time_t)(remain_ns / 1000000000LL);
        req.tv_nsec = (long)(remain_ns % 1000000000LL);
        nanosleep(&req, NULL);
    }
}

static void dispatch_pending_events(void) {
    if (g_reauth_requested) {
        int renew_dhcp = g_reauth_dhcp_requested ? 1 : 0;
        g_reauth_dhcp_requested = 0;
        g_reauth_requested = 0;
        perform_reauth(renew_dhcp);
    }
    if (g_restart_requested) {
        g_restart_requested = 0;
        perform_restart_auth();
    }
    if (g_watchdog_requested) {
        g_watchdog_requested = 0;
        if (PRIV->state != EAP_STATE_SUCCESS && PRIV->state != EAP_STATE_FAILURE
                && PRIV->state != EAP_STATE_UNKNOWN) {
            switch_to_state(PRIV->state, PRIV->last_recv_frame);
            reset_state_watchdog();
        }
    }
    if (g_pending_cb != NULL) {
        void (*cb)(void*) = g_pending_cb;
        void* arg = g_pending_cb_arg;
        g_pending_cb = NULL;
        g_pending_cb_arg = NULL;
        cb(arg);
    }
}

/*
 * The transition functions
 *
 * Send appropriate authentication frame for specific state.
 * Besides that, deal with watchdog as well.
 */
static RESULT trans_to_preparing(ETH_EAP_FRAME* frame) {
    PR_INFO("========================");
    PR_INFO("MiniEAP " VERSION "已启动");
    IF_IMPL* _if_impl = get_if_impl();
    if (g_stop_requested) {
        if (g_stop_from_control_file) {
            PR_INFO("收到停止请求，正在退出……");
        }
        disable_state_watchdog();
        return SUCCESS;
    }
    if (get_program_config()->logoff_before_start) {
        // A run that died without logging off (shutdown, crash, lid closed) can
        // leave the server holding our old session; it then answers the next
        // Start with a Success while the switch port stays closed - "connected"
        // with no network until a manual stop/start sends the Logoff for us.
        PR_INFO("正在发送 EAPOL-Logoff 清除服务器上可能残留的旧会话");
        state_mach_send_eapol_simple(EAPOL_LOGOFF);
        wait_monotonic_interruptible(2);
    }
    if (g_stop_requested) {
        if (g_stop_from_control_file) {
            PR_INFO("收到停止请求，正在退出……");
        }
        disable_state_watchdog();
        return SUCCESS;
    }
    RESULT ret = switch_to_state(EAP_STATE_START_SENT, frame);
    while (!g_stop_requested) {
        dispatch_pending_events();
        if (g_stop_requested) {
            if (g_stop_from_control_file) {
                PR_INFO("收到停止请求，正在退出……");
            }
            break;
        }
        RESULT cap_ret = _if_impl->start_capture(_if_impl); // Returns on breakloop or error
        if (g_stop_requested) {
            if (g_stop_from_control_file) {
                PR_INFO("收到停止请求，正在退出……");
            }
            break;
        }
        dispatch_pending_events();
        if (IS_FAIL(cap_ret)) {
            break;
        }
    }
    return ret;
}

static RESULT trans_to_start_sent(ETH_EAP_FRAME* frame) {
    PR_INFO("正在查找认证服务器");
    g_ever_sent_start = 1;
    return state_mach_send_eapol_simple(EAPOL_START);
}

static RESULT trans_to_identity_sent(ETH_EAP_FRAME* frame) {
    PR_INFO("正在回应用户名请求");
    return state_mach_send_identity_response(frame);
}

static RESULT trans_to_challenge_sent(ETH_EAP_FRAME* frame) {
    PR_INFO("正在回应密码请求");
    return state_mach_send_challenge_response(frame);
}

static RESULT trans_to_success(ETH_EAP_FRAME* frame) {
    disable_state_watchdog(); // Session finished,do not wait for new packets.
    return state_mach_process_success(frame);
}

static RESULT trans_to_failure(ETH_EAP_FRAME* frame) {
    disable_state_watchdog(); // Same as above.
    return state_mach_process_failure(frame);
}

/*
 * Look up the transition function for specific state, call it
 * and change the PRIV->state if it succeeds.
 *
 * Sets up watchdog when entering a new state (this watchdog will be
 * fed/reload when it barks, do not worry about that here). One can cancel
 * this watchdog in transition function if needed.
 */
RESULT switch_to_state(EAP_STATE state, ETH_EAP_FRAME* frame) {
    int i;

    if (PRIV->state == state) {
        PROG_CONFIG* _cfg = get_program_config();
        PRIV->state_last_count++;
        if (_cfg->max_retries > 0 && PRIV->state_last_count >= _cfg->max_retries) {
            PR_ERR("在 %d 状态已经停留了 %d 次，达到指定次数，正在退出……", PRIV->state, _cfg->max_retries);
            exit(EXIT_FAILURE);
        }
    } else {
        /*
         * Reset watchdog before calling trans func
         * in case we need to cancel it there.
         * e.g. after success
         */
        PRIV->state_last_count = 0;
        reset_state_watchdog();
    }

    for (i = 0; i < (int)(sizeof(g_transition_table) / sizeof(STATE_TRANSITION)); ++i) {
        if (state == g_transition_table[i].state) {
            if (g_transition_table[i].trans_func != NULL
                    && IS_FAIL(g_transition_table[i].trans_func(frame))) {
                exit(EXIT_FAILURE);
            } else {
                PRIV->state = state;
            }
            return SUCCESS;
        }
    }
    PR_WARN("%d 状态未定义", (int)state);
    return SUCCESS;
}
