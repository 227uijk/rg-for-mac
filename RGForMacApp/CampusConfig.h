#ifndef RG_CAMPUS_CONFIG_H
#define RG_CAMPUS_CONFIG_H

#import <Foundation/Foundation.h>

static NSString * const AppName = @"RG For Mac";
static NSString * const KeychainService = @"com.rgformac.app";
static NSString * const KeychainAccountUsername = @"campus-username";
static NSString * const KeychainAccountPassword = @"campus-password";
static NSString * const DefaultCampusUser = @""; // 首次运行会弹窗让你填自己的校园网账号，这里不需要写死

// 华南农业大学锐捷认证参数；适配其他学校时通常只需调整这里
static NSString * const ServiceHex = @"39:d3d0cfdf3178c9cfcdf800000000000000000000000000000000000000000000:r";
static NSString * const VersionString = @"RG-SU For Mac V1.35";
static NSString * const DNS1 = @"114.114.114.114";
static NSString * const DNS2 = @"114.114.115.115";

static NSString * const PrefSelectedInterface = @"selected-interface";
// The interface the running minieap was launched on, so an in-place re-auth is
// only used while it is still the one we would pick.
static NSString * const PrefRunningInterface = @"running-interface";

// Request files minieap polls for once a second (see pid_lock.h); writing one
// needs no administrator prompt because the directory belongs to this user.
static NSString * const StopRequestSuffix = @".stop";
static NSString * const ReauthRequestSuffix = @".reauth";
static NSString * const ReauthDHCPRequestSuffix = @".reauth-dhcp";
static const NSTimeInterval kStopRequestTimeout = 4.0;
static const NSTimeInterval kReauthRequestTimeout = 3.0;

// Retrying happens inside minieap itself: it already holds root, so a retry
// no longer needs another administrator prompt the way relaunching it would.
// Timeouts (no server reply, e.g. cable out) retry forever; outright rejections
// stop after this many so a wrong password cannot hammer the server all night.
static const NSInteger kMiniEAPMaxFailures = 10;
static const NSInteger kMiniEAPWaitAfterFailSeconds = 25; // Give the server time to clear the stale prior session

// Status ticks between full rescans of the interface list, as a safety net for
// changes the SCDynamicStore notification might miss.
static const NSInteger kInterfaceRescanTicks = 20;

// USB/Thunderbolt adapters take a moment to come back after wake; reconnecting
// right away tends to find no interface (or the wrong one).
static const NSTimeInterval kWakeReconnectDelay = 4.0;
static const NSTimeInterval kWakeGraceWindow = 60.0;

// minieap's online marker only means the server said EAP-Success. A server still
// holding a stale session, or a DHCP lease that never refreshed, can say that
// with the port effectively dead, so "已连接" waits for a real reachability probe.
// After this long authenticated-but-unreachable, the app repairs once on its own.
static const NSTimeInterval kOnlineVerifyGrace = 30.0;

// Probes while verified only need to notice the network silently dying.
static const NSInteger kVerifiedProbeTicks = 10;
static const NSInteger kProbeFailuresBeforeOffline = 3;

// Settle delay after an Ethernet link comes up (or cable is replugged) so the
// driver and switch port finish negotiating before we start/re-check auth.
static const NSTimeInterval kLinkSettleDelay = 2.0;

// Coalesce bursts of SCDynamicStore notifications (e.g. toggling proxy TUN).
static const NSTimeInterval kNetworkChangeDebounce = 0.25;

// Long enough for someone who walked away from the admin prompt; killing
// osascript does not take the prompt down, so a short limit just left a
// dialog that did nothing when finally answered.
static const NSTimeInterval kAdminPromptTimeout = 120.0;

// Monotonic clock (immune to NTP wall-clock jumps right after coming online).
static inline NSTimeInterval RGMonotonicNow(void) {
    return [NSProcessInfo processInfo].systemUptime;
}

#endif
