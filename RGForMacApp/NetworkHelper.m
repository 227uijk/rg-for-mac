#import "NetworkHelper.h"
#import "CampusConfig.h"
#import <Security/Security.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_media.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

@implementation NetworkInterfaceInfo

- (NSString *)description {
    NSString *status = self.isActive ? @"[已插线]" : @"[未插线]";
    if (self.ipv4Address.length > 0) {
        return [NSString stringWithFormat:@"%@ (%@) %@ - %@", self.bsdName, self.displayName, status, self.ipv4Address];
    }
    return [NSString stringWithFormat:@"%@ (%@) %@", self.bsdName, self.displayName, status];
}

@end

@interface RGProbeRaceState : NSObject {
@public
    atomic_bool succeeded;
    atomic_bool cancelled;
    atomic_int remaining;
}
@property(nonatomic, strong) dispatch_semaphore_t doneSemaphore;
@end

@implementation RGProbeRaceState
- (instancetype)initWithCount:(int)count {
    self = [super init];
    if (self) {
        atomic_init(&succeeded, false);
        atomic_init(&cancelled, false);
        atomic_init(&remaining, count);
        _doneSemaphore = dispatch_semaphore_create(0);
    }
    return self;
}
@end

typedef struct {
    int fd;
    NSTimeInterval deadline;
    __unsafe_unretained RGProbeRaceState *state;
} RGBoundIOContext;

static int rgWaitSocket(int fd, short events, NSTimeInterval deadline, RGProbeRaceState *state) {
    while (YES) {
        if (atomic_load(&state->cancelled)) {
            return -2;
        }
        NSTimeInterval remaining = deadline - RGMonotonicNow();
        if (remaining <= 0) {
            return 0;
        }
        int waitMs = (int)(remaining * 1000.0);
        if (waitMs > 100) waitMs = 100;
        if (waitMs <= 0) waitMs = 1;
        struct pollfd pfd = { .fd = fd, .events = events, .revents = 0 };
        int ready = poll(&pfd, 1, waitMs);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (ready > 0) {
            if (pfd.revents & POLLNVAL) return -1;
            return 1;
        }
    }
}

static int rgConnectBoundIPv4(unsigned int ifindex, const char *ip, uint16_t port,
                              NSTimeInterval deadline, RGProbeRaceState *state) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int nosig = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0
        || setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0
        || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
        if (rgWaitSocket(fd, POLLOUT, deadline, state) <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t len = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static OSStatus rgSSLRead(SSLConnectionRef ref, void *data, size_t *dataLength) {
    RGBoundIOContext *io = (RGBoundIOContext *)ref;
    size_t want = *dataLength;
    size_t got = 0;
    while (got < want) {
        int wait = rgWaitSocket(io->fd, POLLIN, io->deadline, io->state);
        if (wait <= 0) {
            *dataLength = got;
            return wait == 0 ? errSSLWouldBlock : errSSLClosedAbort;
        }
        ssize_t n = read(io->fd, (uint8_t *)data + got, want - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            *dataLength = got;
            return errSSLClosedGraceful;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            continue;
        } else {
            *dataLength = got;
            return errSSLClosedAbort;
        }
    }
    *dataLength = got;
    return noErr;
}

static OSStatus rgSSLWrite(SSLConnectionRef ref, const void *data, size_t *dataLength) {
    RGBoundIOContext *io = (RGBoundIOContext *)ref;
    size_t want = *dataLength;
    size_t sent = 0;
    while (sent < want) {
        int wait = rgWaitSocket(io->fd, POLLOUT, io->deadline, io->state);
        if (wait <= 0) {
            *dataLength = sent;
            return wait == 0 ? errSSLWouldBlock : errSSLClosedAbort;
        }
        ssize_t n = write(io->fd, (const uint8_t *)data + sent, want - sent);
        if (n > 0) {
            sent += (size_t)n;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            continue;
        } else {
            *dataLength = sent;
            return errSSLClosedAbort;
        }
    }
    *dataLength = sent;
    return noErr;
}

// Performs a real TLS 1.2+ handshake with system CA + hostname verification over
// a BSD socket pinned with IP_BOUND_IF. Bypasses system proxies, TUN routes, and
// Fake-IP DNS, while cryptographically rejecting captive-portal MITM certificates
// (such as Ruijie's self-signed ruijie.com.cn interceptor on TCP 443).
static BOOL rgProbeVerifiedTLS(unsigned int ifindex, const char *ip, uint16_t port,
                               const char *sni, NSTimeInterval deadline, RGProbeRaceState *state) {
    int fd = rgConnectBoundIPv4(ifindex, ip, port, deadline, state);
    if (fd < 0) {
        return NO;
    }

    SSLContextRef ctx = SSLCreateContext(NULL, kSSLClientSide, kSSLStreamType);
    if (!ctx) {
        close(fd);
        return NO;
    }
    RGBoundIOContext io = { .fd = fd, .deadline = deadline, .state = state };
    SSLSetIOFuncs(ctx, rgSSLRead, rgSSLWrite);
    SSLSetConnection(ctx, &io);
    SSLSetPeerDomainName(ctx, sni, strlen(sni));
    SSLSetProtocolVersionMin(ctx, kTLSProtocol12);

    OSStatus status;
    do {
        status = SSLHandshake(ctx);
    } while (status == errSSLWouldBlock
             && !atomic_load(&state->cancelled)
             && RGMonotonicNow() < deadline);

    if (status == noErr && !atomic_load(&state->cancelled)) {
        SSLClose(ctx);
    }
    CFRelease(ctx);
    close(fd);
    return status == noErr;
}

#pragma clang diagnostic pop

static BOOL rgProbeDNSOverTCP(unsigned int ifindex, const char *ip,
                              NSTimeInterval deadline, RGProbeRaceState *state) {
    int fd = rgConnectBoundIPv4(ifindex, ip, 53, deadline, state);
    if (fd < 0) {
        return NO;
    }

    // Minimal DNS-over-TCP query: 2-byte length (17) + header (txID 0x5247, RD=1,
    // QDCOUNT=1) + root "." NS IN.
    static const uint16_t kTxID = 0x5247;
    static const uint8_t query[] = {
        0x00, 0x11,
        0x52, 0x47, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x01
    };

    size_t sent = 0;
    while (sent < sizeof(query)) {
        if (rgWaitSocket(fd, POLLOUT, deadline, state) <= 0) {
            close(fd);
            return NO;
        }
        ssize_t n = write(fd, query + sent, sizeof(query) - sent);
        if (n > 0) {
            sent += (size_t)n;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            continue;
        } else {
            close(fd);
            return NO;
        }
    }

    uint8_t reply[14];
    size_t got = 0;
    while (got < sizeof(reply)) {
        if (rgWaitSocket(fd, POLLIN, deadline, state) <= 0) {
            close(fd);
            return NO;
        }
        ssize_t n = read(fd, reply + got, sizeof(reply) - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            continue;
        } else {
            close(fd);
            return NO;
        }
    }
    close(fd);
    NSData *replyData = [NSData dataWithBytesNoCopy:reply length:got freeWhenDone:NO];
    return [NetworkHelper isValidDNSOverTCPReply:replyData expectedTxID:kTxID];
}

@implementation NetworkHelper

+ (BOOL)isVirtualOrIgnoredInterface:(NSString *)bsdName {
    if (bsdName.length == 0) return YES;
    NSArray<NSString *> *prefixes = @[
        @"awdl", @"llw", @"utun", @"anpi", @"lo", @"gif", @"stf", @"ap", @"bridge", @"vmenet", @"ipsec", @"ppp"
    ];
    for (NSString *prefix in prefixes) {
        if ([bsdName hasPrefix:prefix]) {
            return YES;
        }
    }
    return NO;
}

+ (BOOL)dynamicStoreKeysContainPhysicalChange:(NSArray<NSString *> *)changedKeys {
    if (changedKeys.count == 0) {
        return YES;
    }
    for (id keyObj in changedKeys) {
        if (![keyObj isKindOfClass:[NSString class]]) {
            continue;
        }
        NSString *key = (NSString *)keyObj;
        // Keys of shape "State:/Network/Interface/<bsdName>/<Attr>" carry the interface name at index 3.
        if ([key hasPrefix:@"State:/Network/Interface/"]) {
            NSArray<NSString *> *parts = [key componentsSeparatedByString:@"/"];
            if (parts.count >= 4 && [self isVirtualOrIgnoredInterface:parts[3]]) {
                continue;
            }
        }
        return YES;
    }
    return NO;
}

+ (BOOL)isInterfaceActive:(NSString *)bsdName {
    if (bsdName.length == 0) return NO;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return NO;
    struct ifmediareq ifmr;
    memset(&ifmr, 0, sizeof(ifmr));
    strlcpy(ifmr.ifm_name, bsdName.UTF8String, sizeof(ifmr.ifm_name));
    BOOL active = NO;
    if (ioctl(s, SIOCGIFMEDIA, &ifmr) >= 0) {
        if (ifmr.ifm_status & IFM_AVALID) {
            active = (ifmr.ifm_status & IFM_ACTIVE) != 0;
        }
    }
    close(s);
    return active;
}

+ (NSString *)getIPv4AddressForInterface:(NSString *)ifname {
    if (ifname.length == 0) return nil;
    struct ifaddrs *interfaces = NULL;
    NSString *address = nil;
    if (getifaddrs(&interfaces) == 0) {
        for (struct ifaddrs *temp_addr = interfaces; temp_addr != NULL; temp_addr = temp_addr->ifa_next) {
            if (temp_addr->ifa_name && temp_addr->ifa_addr && temp_addr->ifa_addr->sa_family == AF_INET) {
                if (strcmp(temp_addr->ifa_name, ifname.UTF8String) == 0) {
                    char ipStr[INET_ADDRSTRLEN] = {0};
                    struct sockaddr_in *addr_in = (struct sockaddr_in *)temp_addr->ifa_addr;
                    if (inet_ntop(AF_INET, &(addr_in->sin_addr), ipStr, sizeof(ipStr)) != NULL) {
                        address = [NSString stringWithUTF8String:ipStr];
                        break;
                    }
                }
            }
        }
        freeifaddrs(interfaces);
    }
    return address;
}

+ (NSArray<NetworkInterfaceInfo *> *)allEthernetInterfaces {
    NSMutableArray<NetworkInterfaceInfo *> *results = [NSMutableArray array];
    NSArray *interfaces = (__bridge_transfer NSArray *)SCNetworkInterfaceCopyAll();
    for (id iface in interfaces) {
        SCNetworkInterfaceRef scIface = (__bridge SCNetworkInterfaceRef)iface;
        NSString *bsdName = (__bridge NSString *)SCNetworkInterfaceGetBSDName(scIface);
        NSString *displayName = (__bridge NSString *)SCNetworkInterfaceGetLocalizedDisplayName(scIface);
        NSString *type = (__bridge NSString *)SCNetworkInterfaceGetInterfaceType(scIface);

        if (!bsdName.length) continue;

        // 只保留 Ethernet 类型
        if (![type isEqualToString:(__bridge NSString *)kSCNetworkInterfaceTypeEthernet]) {
            continue;
        }
        if ([self isVirtualOrIgnoredInterface:bsdName]) {
            continue;
        }

        NetworkInterfaceInfo *info = [[NetworkInterfaceInfo alloc] init];
        info.bsdName = bsdName;
        info.displayName = displayName ?: bsdName;
        info.type = type ?: @"Ethernet";
        info.isActive = [self isInterfaceActive:bsdName];
        info.ipv4Address = [self getIPv4AddressForInterface:bsdName];
        [results addObject:info];
    }

    // 稳定排序：已插线优先，其次 BSD 名自然顺序
    [results sortUsingComparator:^NSComparisonResult(NetworkInterfaceInfo *a, NetworkInterfaceInfo *b) {
        if (a.isActive != b.isActive) {
            return a.isActive ? NSOrderedAscending : NSOrderedDescending;
        }
        return [a.bsdName compare:b.bsdName options:NSNumericSearch];
    }];
    return results;
}

+ (NetworkInterfaceInfo *)bestEthernetInterfaceFromList:(NSArray<NetworkInterfaceInfo *> *)all
                                              preferred:(NSString *)preferred {
    if (all.count == 0) {
        return nil;
    }
    if (preferred.length > 0 && ![preferred isEqualToString:@"auto"]) {
        for (NetworkInterfaceInfo *info in all) {
            if ([info.bsdName isEqualToString:preferred]) {
                return info;
            }
        }
    }
    // 优先选择处于 Active 且拿到非链路本地 IPv4 的有线网卡
    for (NetworkInterfaceInfo *info in all) {
        if (info.isActive && info.ipv4Address.length > 0 && ![self isLinkLocalIPv4:info.ipv4Address]) {
            return info;
        }
    }
    // 其次选择任意处于 Active 状态的有线网卡
    for (NetworkInterfaceInfo *info in all) {
        if (info.isActive) {
            return info;
        }
    }
    return all.firstObject;
}

+ (NetworkInterfaceInfo *)bestEthernetInterfaceWithPreferred:(NSString *)preferred {
    return [self bestEthernetInterfaceFromList:[self allEthernetInterfaces] preferred:preferred];
}

+ (BOOL)isLinkLocalIPv4:(NSString *)ip {
    return ip.length > 0 && [ip hasPrefix:@"169.254."];
}

// The DHCP router of the service bound to this interface, if any.
+ (NSString *)routerForInterface:(NSString *)ifname {
    if (ifname.length == 0) return nil;
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RGForMacProbe"), NULL, NULL);
    if (!store) return nil;
    NSDictionary *values = (__bridge_transfer NSDictionary *)SCDynamicStoreCopyMultiple(
        store, NULL, (__bridge CFArrayRef)@[@"State:/Network/Service/[^/]+/IPv4"]);
    CFRelease(store);
    for (NSDictionary *ipv4 in values.allValues) {
        if (![ipv4 isKindOfClass:[NSDictionary class]]) continue;
        if (![ipv4[@"InterfaceName"] isEqual:ifname]) continue;
        NSString *router = ipv4[@"Router"];
        if ([router isKindOfClass:[NSString class]] && router.length > 0) return router;
    }
    return nil;
}

// Returns the highest-priority active physical network interface (e.g. en0 or en6),
// looking past TUN virtual interfaces created by proxy tools.
+ (NSString *)primaryPhysicalInterfaceName {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RGForMacPrimary"), NULL, NULL);
    if (!store) return nil;

    NSDictionary *globalIPv4 = (__bridge_transfer NSDictionary *)SCDynamicStoreCopyValue(
        store, CFSTR("State:/Network/Global/IPv4"));
    NSString *primary = [globalIPv4 isKindOfClass:[NSDictionary class]] ? globalIPv4[@"PrimaryInterface"] : nil;
    if ([primary isKindOfClass:[NSString class]] && primary.length > 0
        && ![self isVirtualOrIgnoredInterface:primary]) {
        CFRelease(store);
        return primary;
    }

    // PrimaryInterface is a TUN (e.g. utun8); fall back to the first service in
    // Setup:/Network/Global/IPv4 ServiceOrder that has a live non-link-local IPv4.
    NSDictionary *setupGlobal = (__bridge_transfer NSDictionary *)SCDynamicStoreCopyValue(
        store, CFSTR("Setup:/Network/Global/IPv4"));
    NSArray *order = [setupGlobal isKindOfClass:[NSDictionary class]] ? setupGlobal[@"ServiceOrder"] : nil;
    if ([order isKindOfClass:[NSArray class]]) {
        for (id serviceID in order) {
            if (![serviceID isKindOfClass:[NSString class]]) continue;
            NSString *key = [NSString stringWithFormat:@"State:/Network/Service/%@/IPv4", serviceID];
            NSDictionary *svcIPv4 = (__bridge_transfer NSDictionary *)SCDynamicStoreCopyValue(
                store, (__bridge CFStringRef)key);
            if (![svcIPv4 isKindOfClass:[NSDictionary class]]) continue;
            NSString *ifname = svcIPv4[@"InterfaceName"];
            NSString *router = svcIPv4[@"Router"];
            NSArray *addrs = svcIPv4[@"Addresses"];
            NSString *firstIP = ([addrs isKindOfClass:[NSArray class]] && addrs.count > 0) ? addrs.firstObject : nil;
            if ([ifname isKindOfClass:[NSString class]] && ![self isVirtualOrIgnoredInterface:ifname]
                && [router isKindOfClass:[NSString class]] && router.length > 0
                && [firstIP isKindOfClass:[NSString class]] && ![self isLinkLocalIPv4:firstIP]) {
                CFRelease(store);
                return ifname;
            }
        }
    }

    CFRelease(store);
    return nil;
}

+ (BOOL)isValidDNSOverTCPReply:(NSData *)data expectedTxID:(uint16_t)txID {
    if (data.length < 14) {
        return NO;
    }
    const uint8_t *b = (const uint8_t *)data.bytes;
    uint16_t msgLen = (uint16_t)((b[0] << 8) | b[1]);
    uint16_t replyTxID = (uint16_t)((b[2] << 8) | b[3]);
    uint8_t flagsHi = b[4];
    uint8_t flagsLo = b[5];
    uint16_t anCount = (uint16_t)((b[8] << 8) | b[9]);
    uint16_t nsCount = (uint16_t)((b[10] << 8) | b[11]);

    BOOL isResponse = (flagsHi & 0x80) != 0;
    BOOL noError = (flagsLo & 0x0F) == 0;
    return msgLen >= 12 && replyTxID == txID && isResponse && noError && (anCount > 0 || nsCount > 0);
}

// Races two TLS-verified HTTPS literal-IP probes and two DNS-over-TCP probes,
// all pinned to `ifname` via IP_BOUND_IF:
// - Literal IPs avoid system DNS (immune to Clash/Mihomo Fake-IP 198.18.0.2).
// - IP_BOUND_IF routes strictly through `ifname`'s scoped table (immune to
//   system proxies, TUN/enhanced-mode routes, and Wi-Fi default routes).
// - Cryptographic TLS cert verification + DNS reply validation reject Ruijie's
//   captive-portal TCP 80/443 interceptor that returns fake TCP SYN-ACK + self-
//   signed certificates before authentication.
+ (BOOL)probeReachabilityOnInterface:(NSString *)ifname {
    if (ifname.length == 0) return NO;
    unsigned int ifindex = if_nametoindex(ifname.UTF8String);
    if (ifindex == 0) return NO;

    static const NSTimeInterval kProbeTimeout = 2.8;
    NSTimeInterval deadline = RGMonotonicNow() + kProbeTimeout;
    RGProbeRaceState *state = [[RGProbeRaceState alloc] initWithCount:4];
    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);

    void (^finishOne)(BOOL) = ^(BOOL ok) {
        if (ok) {
            bool expected = false;
            if (atomic_compare_exchange_strong(&state->succeeded, &expected, true)) {
                atomic_store(&state->cancelled, true);
                dispatch_semaphore_signal(state.doneSemaphore);
            }
        }
        if (atomic_fetch_sub(&state->remaining, 1) == 1) {
            dispatch_semaphore_signal(state.doneSemaphore);
        }
    };

    dispatch_async(q, ^{
        finishOne(rgProbeVerifiedTLS(ifindex, "223.5.5.5", 443, "dns.alidns.com", deadline, state));
    });
    dispatch_async(q, ^{
        finishOne(rgProbeVerifiedTLS(ifindex, "1.12.12.12", 443, "doh.pub", deadline, state));
    });
    dispatch_async(q, ^{
        finishOne(rgProbeDNSOverTCP(ifindex, "223.5.5.5", deadline, state));
    });
    dispatch_async(q, ^{
        finishOne(rgProbeDNSOverTCP(ifindex, "114.114.114.114", deadline, state));
    });

    dispatch_semaphore_wait(state.doneSemaphore,
                            dispatch_time(DISPATCH_TIME_NOW, (int64_t)((kProbeTimeout + 0.1) * NSEC_PER_SEC)));
    atomic_store(&state->cancelled, true);
    return atomic_load(&state->succeeded) ? YES : NO;
}

@end
