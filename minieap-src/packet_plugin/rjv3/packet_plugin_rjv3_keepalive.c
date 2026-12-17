#include "if_impl.h"
#include "logging.h"
#include "net_util.h"
#include "packet_plugin_rjv3_priv.h"
#include "packet_plugin_rjv3_keepalive.h"
#include "misc.h"

#include <net/if.h>
#include <pcap.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * 心跳实现说明（独立线程 + 独立 pcap handle，macOS 死锁根因修复版）
 *
 * 原实现把心跳挂在 SIGALRM 处理器里，直接往主线程 pcap_loop() 正在使用的
 * 同一个 handle 调 pcap_inject()。libpcap 不可重入，在 macOS 上认证成功后的
 * 第一帧心跳就会死锁在 libpcap 内部锁里，导致心跳一帧发不出、闹钟系统整体
 * 停摆、约 250 秒后被服务端超时踢下线（由 @cy948 在实机抓包定位）。
 *
 * 修复方式：心跳在独立的 detached pthread 中运行，打开自己独占的 pcap
 * handle 拼装并发送 45 字节 0xbf 帧，与主线程抓包完全隔离。
 */

#define PRIV ((rjv3_priv*)(this->priv))

#define KA_FRAME_MAX 128
#define KA_FIRST_DELAY 2 /* 认证成功后第一次心跳的延迟（秒） */

static uint32_t g_echokey;
static uint32_t g_echono;
static uint8_t g_dest_mac[6];

// Protects g_echokey/g_echono/g_dest_mac when the main thread updates them on
// re-auth while the heartbeat thread builds frames from them.
static pthread_mutex_t g_ka_params_lock = PTHREAD_MUTEX_INITIALIZER;

static pthread_t g_ka_thread;
static volatile sig_atomic_t g_ka_running = 0;
static volatile sig_atomic_t g_ka_stop = 0;
static int g_ka_interval = 60;
static char g_ka_ifname[IFNAMSIZ] = {0};
static uint8_t g_ka_src_mac[6];

void rjv3_set_keepalive_echokey(uint32_t key) {
    pthread_mutex_lock(&g_ka_params_lock);
    g_echokey = key;
    pthread_mutex_unlock(&g_ka_params_lock);
}

void rjv3_set_keepalive_echono(uint32_t no) {
    pthread_mutex_lock(&g_ka_params_lock);
    g_echono = no;
    pthread_mutex_unlock(&g_ka_params_lock);
}

void rjv3_set_keepalive_dest_mac(uint8_t* mac) {
    pthread_mutex_lock(&g_ka_params_lock);
    memmove(g_dest_mac, mac, 6);
    pthread_mutex_unlock(&g_ka_params_lock);
}

void rjv3_keepalive_stop(void) {
    /* 无锁通知心跳线程退出，可安全调用而不会阻塞或死锁 */
    g_ka_stop = 1;
}

void rjv3_keepalive_reset(void) {
    g_ka_stop = 1;
    pthread_mutex_lock(&g_ka_params_lock);
    g_echokey = 0;
    g_echono = 0;
    pthread_mutex_unlock(&g_ka_params_lock);
}

/* 组装一帧完整的锐捷私有心跳（14B 以太网头 + 4B EAPOL 头 + 27B 载荷 = 45B） */
static int build_keepalive_frame(uint8_t* out) {
    static const uint8_t _tpl[27] = {
        0xFF, 0xFF, 0x37, 0x77, 0x7F, 0x9F, 0xFF, 0xFF, 0xD9, 0x13, 0xFF, 0xFF, 0x37, 0x77,
        0x7F, 0x9F, 0xFF, 0xFF, 0xF7, 0x2B, 0xFF, 0xFF, 0x37, 0x77, 0x7F, 0x3F, 0xFF
    };
    uint8_t _body[27];
    uint8_t* _p = out;
    uint8_t _dest[6];
    uint32_t _num1, _num2;

    pthread_mutex_lock(&g_ka_params_lock);
    memmove(_dest, g_dest_mac, 6);
    _num1 = g_echokey + g_echono;
    _num2 = g_echono++;
    pthread_mutex_unlock(&g_ka_params_lock);

    memmove(_body, _tpl, sizeof(_body));
    _body[6]  = (uint8_t)~bit_reverse((uint8_t)((_num1 >> 24) & 0xff));
    _body[7]  = (uint8_t)~bit_reverse((uint8_t)((_num1 >> 16) & 0xff));
    _body[8]  = (uint8_t)~bit_reverse((uint8_t)((_num1 >> 8) & 0xff));
    _body[9]  = (uint8_t)~bit_reverse((uint8_t)(_num1 & 0xff));
    _body[16] = (uint8_t)~bit_reverse((uint8_t)((_num2 >> 24) & 0xff));
    _body[17] = (uint8_t)~bit_reverse((uint8_t)((_num2 >> 16) & 0xff));
    _body[18] = (uint8_t)~bit_reverse((uint8_t)((_num2 >> 8) & 0xff));
    _body[19] = (uint8_t)~bit_reverse((uint8_t)(_num2 & 0xff));

    memmove(_p, _dest, 6);        _p += 6;   /* 目的 MAC：服务端 */
    memmove(_p, g_ka_src_mac, 6); _p += 6;   /* 源 MAC：本机网卡 */
    *_p++ = 0x88; *_p++ = 0x8e;              /* EtherType：EAPOL */
    *_p++ = 0x01;                            /* EAPOL version = 1 */
    *_p++ = (uint8_t)EAPOL_RJ_PROPRIETARY_KEEPALIVE; /* 0xbf */
    *_p++ = 0x00; *_p++ = 30;                /* 保持与官方客户端一致的声明长度 */
    memmove(_p, _body, sizeof(_body)); _p += sizeof(_body);

    return (int)(_p - out);
}

static void* ka_thread_main(void* unused) {
    (void)unused;

    // Keep all control signals handled exclusively by the main thread.
    sigset_t _blocked;
    sigemptyset(&_blocked);
    sigaddset(&_blocked, SIGALRM);
    sigaddset(&_blocked, SIGHUP);
    sigaddset(&_blocked, SIGINT);
    sigaddset(&_blocked, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &_blocked, NULL);

    char _errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* _handle = pcap_open_live(g_ka_ifname, 64, 0, 200, _errbuf);
    if (_handle == NULL) {
        PR_ERR("心跳线程无法打开网卡 %s：%s", g_ka_ifname, _errbuf);
        g_ka_running = 0;
        return NULL;
    }

    int _waited = 0;
    int _first = 1;

    while (!g_ka_stop) {
        sleep(1);
        if (g_ka_stop) {
            break;
        }
        _waited++;
        if (_waited < (_first ? KA_FIRST_DELAY : g_ka_interval)) {
            continue;
        }
        _waited = 0;
        _first = 0;

        uint8_t _frame[KA_FRAME_MAX];
        int _len = build_keepalive_frame(_frame);
        if (pcap_inject(_handle, _frame, (size_t)_len) < 0) {
            PR_ERR("心跳包发送失败：%s", pcap_geterr(_handle));
        }
    }

    pcap_close(_handle);
    g_ka_running = 0;
    return NULL;
}

void rjv3_keepalive_start(struct _packet_plugin* this) {
    IF_IMPL* _if = NULL;

    if (PRIV->heartbeat_interval == 0) {
        return;
    }

    /* 已在运行且没被要求停止：什么都不做（避免出现第二条心跳链） */
    if (g_ka_running && !g_ka_stop) {
        return;
    }

    /* 旧的线程正在退出：短等其清理完成，避免两条链重叠 */
    if (g_ka_running && g_ka_stop) {
        int _wait = 0;
        while (g_ka_running && _wait < 25) {
            usleep(100 * 1000);
            _wait++;
        }
        if (g_ka_running) {
            PR_ERR("旧的心跳线程尚未退出，跳过本次启动");
            return;
        }
    }

    _if = get_if_impl();
    if (_if == NULL) {
        PR_ERR("心跳启动失败：网络界面未初始化");
        return;
    }
    if (IS_FAIL(_if->get_ifname(_if, g_ka_ifname, sizeof(g_ka_ifname)))) {
        PR_ERR("心跳启动失败：无法获取网卡名");
        return;
    }
    if (IS_FAIL(obtain_iface_mac(g_ka_ifname, g_ka_src_mac))) {
        PR_ERR("心跳启动失败：无法获取源 MAC");
        return;
    }

    g_ka_interval = (PRIV->heartbeat_interval > 0) ? PRIV->heartbeat_interval : 60;
    g_ka_stop = 0;

    pthread_attr_t _attr;
    pthread_attr_init(&_attr);
    pthread_attr_setdetachstate(&_attr, PTHREAD_CREATE_DETACHED);

    // Mark running before create: a thread that fails pcap_open_live clears
    // this itself, and must not be overwritten back to 1 afterwards.
    g_ka_running = 1;
    if (pthread_create(&g_ka_thread, &_attr, ka_thread_main, NULL) != 0) {
        g_ka_running = 0;
        pthread_attr_destroy(&_attr);
        PR_ERR("心跳启动失败：无法创建线程");
        return;
    }
    pthread_attr_destroy(&_attr);

    PR_INFO("心跳线程已启动（网卡 %s，间隔 %d 秒，独立 pcap handle）", g_ka_ifname, g_ka_interval);
}
