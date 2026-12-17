#import "NetworkHelper.h"
#import "CampusConfig.h"
#import <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_media.h>
#include <netinet/in.h>
#include <poll.h>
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

@implementation NetworkHelper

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

+ (BOOL)isVirtualOrIgnoredInterface:(NSString *)bsdName {
    NSArray<NSString *> *prefixes = @[
        @"awdl", @"llw", @"utun", @"anpi", @"lo", @"gif", @"stf", @"ap", @"bridge", @"vmenet"
    ];
    for (NSString *prefix in prefixes) {
        if ([bsdName hasPrefix:prefix]) {
            return YES;
        }
    }
    return NO;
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

// Whether traffic actually leaves through this interface, judged by TCP
// connects to a few well-known hosts (and the DHCP router). The sockets are
// pinned to the interface with IP_BOUND_IF, so a proxy app's system proxy
// setting or TUN/"enhanced mode" default route neither helps nor hurts the
// verdict: it reflects the campus port itself, not whatever the proxy does.
// A refused connection counts as reachable - something answered on the wire.
+ (BOOL)probeReachabilityOnInterface:(NSString *)ifname {
    if (ifname.length == 0) return NO;
    unsigned int ifindex = if_nametoindex(ifname.UTF8String);
    if (ifindex == 0) return NO;

    NSMutableArray<NSArray *> *targets = [NSMutableArray arrayWithArray:@[
        @[@"223.5.5.5", @443],
        @[@"114.114.114.114", @53],
        @[@"119.29.29.29", @53],
        @[@"180.76.76.76", @53],
    ]];
    NSString *router = [self routerForInterface:ifname];
    if (router.length > 0) {
        [targets addObject:@[router, @53]];
    }

    enum { kMaxProbeSockets = 8 };
    struct pollfd fds[kMaxProbeSockets];
    nfds_t count = 0;
    BOOL reachable = NO;
    for (NSArray *target in targets) {
        if (count >= kMaxProbeSockets) break;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_len = sizeof(addr);
        addr.sin_family = AF_INET;
        addr.sin_port = htons([target[1] unsignedShortValue]);
        if (inet_pton(AF_INET, [target[0] UTF8String], &addr.sin_addr) != 1) continue;

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0
            || setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0
            || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            close(fd);
            continue;
        }
        int nosig = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 || errno == ECONNREFUSED) {
            reachable = YES;
            close(fd);
            break;
        }
        if (errno != EINPROGRESS) {
            close(fd);
            continue;
        }
        fds[count].fd = fd;
        fds[count].events = POLLOUT;
        fds[count].revents = 0;
        count++;
    }

    NSTimeInterval deadline = RGMonotonicNow() + 3.0;
    nfds_t pending = count;
    while (!reachable && pending > 0) {
        NSTimeInterval remaining = deadline - RGMonotonicNow();
        if (remaining <= 0) break;
        int waitMs = (int)(remaining * 1000.0);
        if (waitMs <= 0) waitMs = 1;
        int ready = poll(fds, count, waitMs);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;
        for (nfds_t i = 0; i < count; i++) {
            if (fds[i].fd < 0 || fds[i].revents == 0) continue;
            if ((fds[i].revents & POLLNVAL) == 0) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0
                    && (err == 0 || err == ECONNREFUSED)) {
                    reachable = YES;
                }
            }
            close(fds[i].fd);
            fds[i].fd = -1;
            pending--;
            if (reachable) break;
        }
    }
    for (nfds_t i = 0; i < count; i++) {
        if (fds[i].fd >= 0) close(fds[i].fd);
    }
    return reachable;
}

@end
