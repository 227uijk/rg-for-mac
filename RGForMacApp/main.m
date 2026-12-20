// RG For Mac — macOS 菜单栏 802.1X 认证客户端
// 校园网认证参数（ServiceHex、VersionString、DNS1/DNS2 等）集中在同目录的 CampusConfig.h 中。

#import <Cocoa/Cocoa.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#import "AdminRunner.h"
#import "CampusConfig.h"
#import "KeychainHelper.h"
#import "NetworkHelper.h"

@interface AppDelegate : NSObject <NSApplicationDelegate, NSMenuDelegate>
@property(nonatomic, strong) NSStatusItem *statusItem;
@property(nonatomic, strong) NSMenu *mainMenu;
@property(nonatomic, strong) NSMenuItem *statusItemText;
@property(nonatomic, strong) NSMenuItem *ifaceItemText;
@property(nonatomic, strong) NSMenuItem *primaryHintItem;
@property(nonatomic, strong) NSMenu *ifaceSubmenu;
@property(nonatomic, strong) NSMenuItem *startItem;
@property(nonatomic, strong) NSMenuItem *stopItem;

@property(nonatomic, strong) NSTimer *timer;
@property(nonatomic, assign) BOOL starting;
@property(nonatomic, assign) BOOL stopping;
@property(nonatomic, assign) BOOL awaitingAuthorization;
@property(nonatomic, assign) BOOL stopRequestedWhileStarting;
@property(nonatomic, assign) BOOL terminatingAfterStop;
@property(nonatomic, copy) NSString *lastStartError;
@property(nonatomic, copy) NSString *lastLoggedStatus;
@property(nonatomic, copy) NSString *activeInterfaceName;
@property(nonatomic, copy) NSString *cachedPrimaryPhysicalInterface;
@property(nonatomic, strong) NSArray<NetworkInterfaceInfo *> *cachedInterfaces;
@property(nonatomic, assign) BOOL userWantsConnected;
@property(nonatomic, assign) BOOL waitingForWiredLink;
@property(nonatomic, assign) BOOL linkResumePending;
@property(nonatomic, assign) NSUInteger linkResumeGeneration;
@property(nonatomic, assign) BOOL wasLinkDownWhileRunning;
@property(nonatomic, assign) NSUInteger replugGeneration;
@property(nonatomic, assign) NSUInteger networkChangeGeneration;
@property(nonatomic, assign) BOOL wasRunningLastTick;
@property(nonatomic, assign) BOOL interfaceCacheValid;
@property(nonatomic, assign) NSInteger ticksSinceInterfaceScan;
@property(nonatomic, assign) NSTimeInterval lastWakeUptime;
@property(nonatomic, assign) BOOL asleep;
@property(nonatomic, assign) BOOL reconnectOnWake;
@property(nonatomic, assign) BOOL poweringOff;
@property(nonatomic, assign) SCDynamicStoreRef dynamicStore;
@property(nonatomic, assign) CFRunLoopSourceRef dynamicStoreSource;

// Real-connectivity tracking on top of minieap's "EAP-Success" marker.
@property(nonatomic, assign) NSTimeInterval onlineSinceUptime;
@property(nonatomic, assign) BOOL networkVerified;
@property(nonatomic, assign) BOOL probeInFlight;
@property(nonatomic, assign) NSInteger probeFailures;
@property(nonatomic, assign) NSInteger ticksSinceProbe;
@property(nonatomic, assign) NSUInteger probeGeneration;
@property(nonatomic, assign) BOOL autoRepairUsed;

- (void)stopAuthThenQuit:(BOOL)quitAfterStop force:(BOOL)force;
- (void)startAuthWithNetworkRepair:(BOOL)repairNetwork allowInPlace:(BOOL)allowInPlace;
- (void)systemNetworkChangedWithKeys:(nullable NSArray<NSString *> *)changedKeys;
@end

@implementation AppDelegate

- (void)applicationDidFinishLaunching:(__unused NSNotification *)notification {
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    [self installEditMainMenu];
    [self prepareDirectories];
    [self rotateLogsIfNeeded];
    [self buildMenu];
    [self refreshInterfaceList];
    [self observeSystemChanges];
    [self updateStatus];

    // Run in common modes so the status line keeps updating while the menu is open
    // (menu tracking runs the loop outside the default mode).
    self.timer = [NSTimer timerWithTimeInterval:3.0 target:self selector:@selector(updateStatus) userInfo:nil repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:self.timer forMode:NSRunLoopCommonModes];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self autoStartIfNeeded];
    });
}

- (void)applicationWillTerminate:(__unused NSNotification *)notification {
    [self.timer invalidate];
    self.timer = nil;
    [[NSWorkspace sharedWorkspace].notificationCenter removeObserver:self];
    if (self.dynamicStoreSource) {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), self.dynamicStoreSource, kCFRunLoopCommonModes);
        CFRelease(self.dynamicStoreSource);
        self.dynamicStoreSource = NULL;
    }
    if (self.dynamicStore) {
        CFRelease(self.dynamicStore);
        self.dynamicStore = NULL;
    }
}

// Accessory apps without a mainMenu Edit menu lose Cmd+C/V/X/A in modal alerts
// (such as the username/password prompt). Providing one restores standard editing.
- (void)installEditMainMenu {
    NSMenu *menuBar = [[NSMenu alloc] init];
    NSMenuItem *editMenuItem = [[NSMenuItem alloc] init];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"编辑"];
    [editMenu addItemWithTitle:@"撤销" action:@selector(undo:) keyEquivalent:@"z"];
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"剪切" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"拷贝" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"粘贴" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"全选" action:@selector(selectAll:) keyEquivalent:@"a"];
    editMenuItem.submenu = editMenu;
    [menuBar addItem:editMenuItem];
    NSApp.mainMenu = menuBar;
}

#pragma mark - Paths & Safety

- (NSString *)supportDir {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/RGForMac"];
}

- (NSString *)logDir {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Logs/RGForMac"];
}

- (NSString *)logFile {
    return [[self logDir] stringByAppendingPathComponent:@"minieap.log"];
}

// The app's own timeline (status changes, probe failures, auto-repairs), next
// to minieap's log, so brief drops can be traced afterwards.
- (NSString *)appLogFile {
    return [[self logDir] stringByAppendingPathComponent:@"app.log"];
}

- (NSString *)pidFile {
    return [[self supportDir] stringByAppendingPathComponent:@"minieap.pid"];
}

- (NSString *)passwordFile {
    return [[self supportDir] stringByAppendingPathComponent:@"minieap.secret"];
}

- (NSString *)onlineMarkerFile {
    return [[self pidFile] stringByAppendingString:@".online"];
}

- (NSString *)requestFileWithSuffix:(NSString *)suffix {
    return [[self pidFile] stringByAppendingString:suffix];
}

- (void)removeRequestFileWithSuffix:(NSString *)suffix {
    unlink([self requestFileWithSuffix:suffix].fileSystemRepresentation);
}

- (NSString *)confFile {
    return [[self supportDir] stringByAppendingPathComponent:@"minieap.conf"];
}

- (NSString *)minieapPath {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSString *resourcePath = [NSBundle.mainBundle pathForResource:@"minieap" ofType:nil];
    if (resourcePath.length > 0) {
        [candidates addObject:resourcePath];
    }
    NSString *bundlePath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"minieap"];
    NSString *executableDirectory = [NSBundle.mainBundle.executablePath stringByDeletingLastPathComponent];
    NSString *siblingPath = [executableDirectory stringByAppendingPathComponent:@"minieap"];
    for (NSString *candidate in @[bundlePath, siblingPath]) {
        if (![candidates containsObject:candidate]) {
            [candidates addObject:candidate];
        }
    }
    for (NSString *candidate in candidates) {
        if ([fm isExecutableFileAtPath:candidate]) {
            return candidate;
        }
    }
    return nil;
}

- (BOOL)runtimePathsAreSafe {
    return [AdminRunner isCurrentUserPath:[self supportDir] mode:S_IFDIR]
        && [AdminRunner isCurrentUserPath:[self logDir] mode:S_IFDIR]
        && [AdminRunner isCurrentUserPath:[self logFile] mode:S_IFREG]
        && [AdminRunner isRegularPath:[self pidFile]];
}

- (void)prepareDirectories {
    BOOL ready = [AdminRunner ensureCurrentUserPath:[self supportDir] mode:S_IFDIR];
    ready = [AdminRunner ensureCurrentUserPath:[self logDir] mode:S_IFDIR] && ready;
    ready = [AdminRunner ensureCurrentUserPath:[self logFile] mode:S_IFREG] && ready;

    BOOL pidReady = [AdminRunner isCurrentUserPath:[self pidFile] mode:S_IFREG];
    if (!pidReady && [AdminRunner isRegularPath:[self pidFile]] && [self miniEAPRunning]) {
        pidReady = YES;
    } else if (!pidReady) {
        pidReady = [AdminRunner ensureCurrentUserPath:[self pidFile] mode:S_IFREG];
    }
    ready = pidReady && ready;
    if (!ready) {
        NSLog(@"运行目录或文件不安全，已禁止启动认证进程");
        return;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:[self confFile]]) {
        [@"" writeToFile:[self confFile] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

#pragma mark - Menu & Interface Selection

- (void)buildMenu {
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.statusItem.button.title = @"RG";
    self.statusItem.button.toolTip = AppName;

    NSMenu *menu = [[NSMenu alloc] initWithTitle:AppName];
    menu.delegate = self;
    self.mainMenu = menu;

    self.statusItemText = [[NSMenuItem alloc] initWithTitle:@"状态：检查中" action:nil keyEquivalent:@""];
    self.ifaceItemText = [[NSMenuItem alloc] initWithTitle:@"网卡：检测中" action:nil keyEquivalent:@""];
    self.ifaceSubmenu = [[NSMenu alloc] initWithTitle:@"选择网卡"];
    self.ifaceItemText.submenu = self.ifaceSubmenu;
    self.primaryHintItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    self.primaryHintItem.hidden = YES;

    self.startItem = [[NSMenuItem alloc] initWithTitle:@"启动认证" action:@selector(startAuth) keyEquivalent:@"s"];
    self.stopItem = [[NSMenuItem alloc] initWithTitle:@"停止认证" action:@selector(stopAuth) keyEquivalent:@"x"];
    NSMenuItem *repair = [[NSMenuItem alloc] initWithTitle:@"修复网络并重连" action:@selector(repairAndReconnect) keyEquivalent:@"r"];
    NSMenuItem *logs = [[NSMenuItem alloc] initWithTitle:@"打开日志文件夹" action:@selector(openLogs) keyEquivalent:@"l"];
    NSMenuItem *account = [[NSMenuItem alloc] initWithTitle:@"修改校园网账号密码" action:@selector(changeCredentials) keyEquivalent:@"p"];
    NSMenuItem *quit = [[NSMenuItem alloc] initWithTitle:@"退出并断开认证" action:@selector(quit) keyEquivalent:@"q"];

    self.startItem.target = self;
    self.stopItem.target = self;
    repair.target = self;
    logs.target = self;
    account.target = self;
    quit.target = self;

    [menu addItem:self.statusItemText];
    [menu addItem:self.ifaceItemText];
    [menu addItem:self.primaryHintItem];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItem:self.startItem];
    [menu addItem:self.stopItem];
    [menu addItem:repair];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItem:logs];
    [menu addItem:account];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItem:quit];
    self.statusItem.menu = menu;
}

- (void)menuWillOpen:(__unused NSMenu *)menu {
    [self refreshInterfaceList];
    [self updateStatus];
}

- (NSString *)savedInterfacePreference {
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:PrefSelectedInterface];
    return saved.length > 0 ? saved : @"auto";
}

- (void)rebuildInterfaceSubmenu {
    [self.ifaceSubmenu removeAllItems];
    NSString *preferred = [self savedInterfacePreference];

    NSMenuItem *autoItem = [[NSMenuItem alloc] initWithTitle:@"自动选择（优先已插线）"
                                                      action:@selector(selectInterfaceItem:)
                                               keyEquivalent:@""];
    autoItem.target = self;
    autoItem.representedObject = @"auto";
    autoItem.state = [preferred isEqualToString:@"auto"] ? NSControlStateValueOn : NSControlStateValueOff;
    [self.ifaceSubmenu addItem:autoItem];
    [self.ifaceSubmenu addItem:[NSMenuItem separatorItem]];

    if (self.cachedInterfaces.count == 0) {
        NSMenuItem *emptyItem = [[NSMenuItem alloc] initWithTitle:@"未检测到以太网接口" action:nil keyEquivalent:@""];
        emptyItem.enabled = NO;
        [self.ifaceSubmenu addItem:emptyItem];
    } else {
        for (NetworkInterfaceInfo *info in self.cachedInterfaces) {
            NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:info.description
                                                          action:@selector(selectInterfaceItem:)
                                                   keyEquivalent:@""];
            item.target = self;
            item.representedObject = info.bsdName;
            item.state = [preferred isEqualToString:info.bsdName] ? NSControlStateValueOn : NSControlStateValueOff;
            [self.ifaceSubmenu addItem:item];
        }
    }

    [self.ifaceSubmenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *refreshItem = [[NSMenuItem alloc] initWithTitle:@"刷新网卡列表"
                                                         action:@selector(refreshInterfacesFromMenu)
                                                  keyEquivalent:@""];
    refreshItem.target = self;
    [self.ifaceSubmenu addItem:refreshItem];
}

- (void)selectInterfaceItem:(NSMenuItem *)sender {
    NSString *choice = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : @"auto";
    [[NSUserDefaults standardUserDefaults] setObject:choice forKey:PrefSelectedInterface];
    [self refreshInterfaceList];
    [self updateStatus];

    NSString *newIface = self.activeInterfaceName;
    NSString *runningIface = [[NSUserDefaults standardUserDefaults] stringForKey:PrefRunningInterface];
    if ([self miniEAPRunning] && !self.starting && !self.stopping
        && newIface.length > 0
        && runningIface.length > 0
        && ![newIface isEqualToString:runningIface]) {
        [NSApp activateIgnoringOtherApps:YES];
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = AppName;
        alert.informativeText = [NSString stringWithFormat:@"已将目标网卡切换为 %@，是否立即在新的网卡上重新认证？", newIface];
        [alert addButtonWithTitle:@"立即重连"];
        [alert addButtonWithTitle:@"稍后"];
        if ([alert runModal] == NSAlertFirstButtonReturn) {
            self.autoRepairUsed = NO;
            [self startAuthWithNetworkRepair:YES allowInPlace:NO];
        }
    }
}

- (void)refreshInterfacesFromMenu {
    [self refreshInterfaceList];
    [self updateStatus];
}

- (void)refreshInterfaceList {
    self.interfaceCacheValid = NO;
    [self effectiveInterfaceName];
}

// Scanning every interface (SCNetworkInterfaceCopyAll + ioctl + getifaddrs each)
// is too much for a 3s tick, so the pick is cached and only redone when the
// system says links changed, after wake, when the menu opens, or every
// kInterfaceRescanTicks ticks.
- (NSString *)effectiveInterfaceName {
    if (!self.interfaceCacheValid) {
        NSArray<NetworkInterfaceInfo *> *all = [NetworkHelper allEthernetInterfaces];
        self.cachedInterfaces = all;
        NetworkInterfaceInfo *best = [NetworkHelper bestEthernetInterfaceFromList:all
                                                                        preferred:[self savedInterfacePreference]];
        self.activeInterfaceName = best.bsdName;
        self.cachedPrimaryPhysicalInterface = [NetworkHelper primaryPhysicalInterfaceName];
        self.interfaceCacheValid = YES;
        self.ticksSinceInterfaceScan = 0;
        [self rebuildInterfaceSubmenu];
    }
    return self.activeInterfaceName;
}

#pragma mark - System Observers

static void DynamicStoreChanged(__unused SCDynamicStoreRef store, CFArrayRef changedKeys, void *info) {
    AppDelegate *delegate = (__bridge AppDelegate *)info;
    NSArray<NSString *> *keys = (__bridge NSArray<NSString *> *)changedKeys;
    [delegate systemNetworkChangedWithKeys:keys];
}

- (void)observeSystemChanges {
    [[NSWorkspace sharedWorkspace].notificationCenter addObserver:self
                                                         selector:@selector(systemDidWake:)
                                                             name:NSWorkspaceDidWakeNotification
                                                           object:nil];
    [[NSWorkspace sharedWorkspace].notificationCenter addObserver:self
                                                         selector:@selector(systemWillSleep:)
                                                             name:NSWorkspaceWillSleepNotification
                                                           object:nil];
    [[NSWorkspace sharedWorkspace].notificationCenter addObserver:self
                                                         selector:@selector(systemWillPowerOff:)
                                                             name:NSWorkspaceWillPowerOffNotification
                                                           object:nil];

    SCDynamicStoreContext context = {0, (__bridge void *)self, NULL, NULL, NULL};
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RGForMac"), DynamicStoreChanged, &context);
    if (!store) {
        return;
    }
    NSArray *keys = @[@"State:/Network/Interface", @"State:/Network/Global/IPv4"];
    NSArray *patterns = @[@"State:/Network/Interface/[^/]+/Link", @"State:/Network/Interface/[^/]+/IPv4"];
    SCDynamicStoreSetNotificationKeys(store, (__bridge CFArrayRef)keys, (__bridge CFArrayRef)patterns);
    CFRunLoopSourceRef source = SCDynamicStoreCreateRunLoopSource(NULL, store, 0);
    if (source) {
        CFRunLoopAddSource(CFRunLoopGetMain(), source, kCFRunLoopCommonModes);
        self.dynamicStoreSource = source;
    }
    self.dynamicStore = store;
}

- (void)systemNetworkChangedWithKeys:(nullable NSArray<NSString *> *)changedKeys {
    // Ignore pure virtual interface churn (utun*, awdl*, llw*, etc.) from proxy TUN toggles.
    if (![NetworkHelper dynamicStoreKeysContainPhysicalChange:changedKeys]) {
        return;
    }
    NSUInteger gen = ++self.networkChangeGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kNetworkChangeDebounce * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (gen != self.networkChangeGeneration) {
            return;
        }
        self.interfaceCacheValid = NO;
        [self updateStatus];
    });
}

- (void)systemWillSleep:(__unused NSNotification *)notification {
    self.asleep = YES;
}

- (void)systemDidWake:(__unused NSNotification *)notification {
    self.asleep = NO;
    self.lastWakeUptime = RGMonotonicNow();
    self.interfaceCacheValid = NO;
    self.autoRepairUsed = NO;
    if (self.networkVerified) {
        // Re-verify immediately after wake in case the campus switch dropped our session while asleep.
        self.ticksSinceProbe = kVerifiedProbeTicks;
    }
    [self updateStatus];
    if (self.reconnectOnWake) {
        self.reconnectOnWake = NO;
        [self scheduleWakeReconnect];
    }
}

- (void)scheduleWakeReconnect {
    self.lastWakeUptime = 0;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kWakeReconnectDelay * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (!self.userWantsConnected || self.starting || self.stopping || [self miniEAPRunning]) {
            return;
        }
        self.interfaceCacheValid = NO;
        NSString *iface = [self effectiveInterfaceName];
        BOOL linkUp = iface.length > 0 && [NetworkHelper isInterfaceActive:iface];
        if (!linkUp) {
            [self enterWaitingForWiredLinkWithReason:@"唤醒后未检测到有线连接，进入待命状态（插入网线后自动重连）"];
            return;
        }
        self.waitingForWiredLink = NO;
        [self startAuthWithNetworkRepair:YES];
    });
}

// Logout/shutdown/restart: the system is about to kill minieap anyway, and an
// administrator prompt here would just make macOS report that we blocked it.
- (void)systemWillPowerOff:(__unused NSNotification *)notification {
    self.poweringOff = YES;
}

#pragma mark - Logs

- (void)appendAppLog:(NSString *)line {
    [AdminRunner appendAppLogLine:line toLogFile:[self appLogFile] logDir:[self logDir]];
}

- (NSString *)messageWithLoggedProblem:(NSString *)message {
    NSString *problem = [AdminRunner lastLoggedProblemInFile:[self logFile]];
    return problem.length ? [NSString stringWithFormat:@"%@\n\n日志里最后的错误：%@", message, problem] : message;
}

- (void)rotateLogsIfNeeded {
    [self prepareDirectories];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attrs = [fm attributesOfItemAtPath:[self logFile] error:nil];
    unsigned long long size = [attrs fileSize];
    // A running minieap keeps appending to the open inode, so renaming it now
    // would leave minieap.log empty and the live log under the rotated name.
    if (size > 2 * 1024 * 1024 && ![self miniEAPRunning]) {
        NSString *name = [NSString stringWithFormat:@"minieap-%@.log", [self timestamp]];
        NSString *rotated = [[self logDir] stringByAppendingPathComponent:name];
        [fm moveItemAtPath:[self logFile] toPath:rotated error:nil];
        [AdminRunner ensureCurrentUserPath:[self logFile] mode:S_IFREG];
    }

    if ([[fm attributesOfItemAtPath:[self appLogFile] error:nil] fileSize] > 1024 * 1024) {
        NSString *old = [[self logDir] stringByAppendingPathComponent:@"app.old.log"];
        [fm removeItemAtPath:old error:nil];
        [fm moveItemAtPath:[self appLogFile] toPath:old error:nil];
    }

    NSDate *cutoff = [NSDate dateWithTimeIntervalSinceNow:-(14 * 24 * 60 * 60)];
    NSArray<NSString *> *files = [fm contentsOfDirectoryAtPath:[self logDir] error:nil];
    for (NSString *file in files) {
        if (![file hasPrefix:@"minieap-"] || ![[file pathExtension] isEqualToString:@"log"]) {
            continue;
        }
        NSString *path = [[self logDir] stringByAppendingPathComponent:file];
        NSDictionary *info = [fm attributesOfItemAtPath:path error:nil];
        NSDate *modified = info[NSFileModificationDate];
        if (modified && [modified compare:cutoff] == NSOrderedAscending) {
            NSURL *url = [NSURL fileURLWithPath:path];
            [[NSWorkspace sharedWorkspace] recycleURLs:@[url] completionHandler:nil];
        }
    }
}

#pragma mark - Status & Connectivity Tracking

- (void)setStatusText:(NSString *)text {
    self.statusItemText.title = text;
    if (![text isEqualToString:self.lastLoggedStatus]) {
        self.lastLoggedStatus = text;
        [self appendAppLog:text];
    }
}

- (void)updateStatus {
    pid_t pid = [self miniEAPProcessID];
    BOOL isRunningNow = pid > 0;
    BOOL isOnlineNow = isRunningNow && [self onlineMarkerPresent];

    BOOL wasRunning = self.wasRunningLastTick;
    self.wasRunningLastTick = isRunningNow;

    // `starting` is cleared only by the start completion handler. During a
    // repair the *old* minieap is still alive while the admin prompt is up;
    // clearing it here on seeing that process let the moment the script killed
    // it look like an unexpected exit ("多次重试后已退出" + auto-connect off).
    [self handlePossibleUnexpectedExitWithRunning:isRunningNow wasRunning:wasRunning];

    if (++self.ticksSinceInterfaceScan >= kInterfaceRescanTicks) {
        self.interfaceCacheValid = NO;
    }
    NSString *iface = [self effectiveInterfaceName];
    NSString *ip = iface ? [NetworkHelper getIPv4AddressForInterface:iface] : nil;
    // minieap has no way to notice a pulled cable once it is authenticated, so
    // its online marker would keep saying "已连接" with the cable out.
    BOOL linkUp = iface.length > 0 && [NetworkHelper isInterfaceActive:iface];
    BOOL linkDown = iface.length > 0 && !linkUp;
    BOOL isAuto = [[self savedInterfacePreference] isEqualToString:@"auto"];
    NSString *ifaceSuffix = ip ? [NSString stringWithFormat:@" (%@)", ip] : @"";
    NSString *modeTag = isAuto ? @"" : @" [手动]";
    self.ifaceItemText.title = [NSString stringWithFormat:@"网卡：%@%@%@", iface ?: @"无", ifaceSuffix, modeTag];

    if (self.starting) {
        // At login the password prompt is easy to miss behind other windows;
        // say what we are actually waiting for instead of a vague "starting".
        self.primaryHintItem.hidden = YES;
        [self setStatusText:self.awaitingAuthorization
            ? @"状态：等待管理员授权（请在系统密码框里确认）"
            : @"状态：正在启动认证…"];
        self.statusItem.button.title = @"RG…";
        self.startItem.enabled = NO;
        self.stopItem.title = @"停止认证";
        self.stopItem.enabled = YES;
        return;
    }
    if (self.stopping) {
        self.primaryHintItem.hidden = YES;
        [self setStatusText:self.awaitingAuthorization
            ? @"状态：等待管理员授权以停止认证"
            : @"状态：正在停止认证…"];
        self.statusItem.button.title = @"RG…";
        self.startItem.enabled = NO;
        self.stopItem.title = @"停止认证";
        self.stopItem.enabled = NO;
        return;
    }

    if (isRunningNow) {
        self.waitingForWiredLink = NO;
        if (linkDown) {
            self.wasLinkDownWhileRunning = YES;
        } else if (linkUp && self.wasLinkDownWhileRunning) {
            self.wasLinkDownWhileRunning = NO;
            self.autoRepairUsed = NO;
            [self scheduleReauthCheckAfterCableReplug];
        }
    } else {
        self.wasLinkDownWhileRunning = NO;
        if (self.waitingForWiredLink && self.userWantsConnected && linkUp && !self.asleep) {
            [self scheduleAutoResumeFromWiredLink];
        }
    }

    [self trackConnectivityOnline:(isOnlineNow && linkUp) interface:iface ip:ip];

    NSString *primaryPhys = self.cachedPrimaryPhysicalInterface;
    if (isOnlineNow && self.networkVerified && iface.length > 0
        && primaryPhys.length > 0 && ![primaryPhys isEqualToString:iface]) {
        self.primaryHintItem.title = [NSString stringWithFormat:
            @"提示：当前主出口为 %@（网络顺序中将有线拖到顶部可优先走有线）", primaryPhys];
        self.primaryHintItem.hidden = NO;
    } else {
        self.primaryHintItem.hidden = YES;
    }

    if (isRunningNow && linkDown) {
        [self setStatusText:@"状态：网线未连接"];
        self.statusItem.button.title = @"RG…";
    } else if (isOnlineNow && self.networkVerified) {
        [self setStatusText:[NSString stringWithFormat:@"状态：已连接 (PID: %d)", (int)pid]];
        self.statusItem.button.title = @"RG✓";
    } else if (isOnlineNow) {
        BOOL overdue = self.onlineSinceUptime > 0 && (RGMonotonicNow() - self.onlineSinceUptime) >= kOnlineVerifyGrace;
        [self setStatusText:overdue ? @"状态：已认证但无法上网（可试“修复网络并重连”）"
                                    : @"状态：已认证，正在等待网络就绪…"];
        self.statusItem.button.title = overdue ? @"RG!" : @"RG…";
    } else if (!isRunningNow && self.waitingForWiredLink) {
        [self setStatusText:@"状态：等待网线接入（插入后自动认证）"];
        self.statusItem.button.title = @"RG";
    } else {
        [self setStatusText:isRunningNow ? @"状态：正在认证中…" : @"状态：未连接"];
        self.statusItem.button.title = isRunningNow ? @"RG…" : @"RG";
    }
    self.startItem.enabled = !isRunningNow;
    if (!isRunningNow && self.waitingForWiredLink) {
        self.stopItem.title = @"取消自动重连";
        self.stopItem.enabled = YES;
    } else {
        self.stopItem.title = @"停止认证";
        self.stopItem.enabled = isRunningNow;
    }
}

- (void)enterWaitingForWiredLinkWithReason:(NSString *)reason updateUI:(BOOL)updateUI {
    self.waitingForWiredLink = YES;
    self.linkResumePending = NO;
    self.linkResumeGeneration++;
    [self resetConnectivityTracking];
    if (reason.length > 0) {
        [self appendAppLog:reason];
    }
    if (updateUI) {
        [self updateStatus];
    }
}

- (void)enterWaitingForWiredLinkWithReason:(NSString *)reason {
    [self enterWaitingForWiredLinkWithReason:reason updateUI:YES];
}

- (void)scheduleAutoResumeFromWiredLink {
    if (self.linkResumePending) {
        return;
    }
    self.linkResumePending = YES;
    NSUInteger gen = ++self.linkResumeGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kLinkSettleDelay * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        self.linkResumePending = NO;
        if (gen != self.linkResumeGeneration) {
            return;
        }
        if (!self.waitingForWiredLink || !self.userWantsConnected
            || self.starting || self.stopping || self.asleep || [self miniEAPRunning]) {
            return;
        }
        self.interfaceCacheValid = NO;
        NSString *iface = [self effectiveInterfaceName];
        BOOL linkUp = iface.length > 0 && [NetworkHelper isInterfaceActive:iface];
        if (!linkUp) {
            return;
        }
        self.waitingForWiredLink = NO;
        self.autoRepairUsed = NO;
        [self appendAppLog:[NSString stringWithFormat:@"检测到有线网卡 %@ 已接入，自动开始认证", iface]];
        [self startAuthWithNetworkRepair:NO];
    });
}

// Pulling and replugging just the RJ45 cable leaves minieap alive with its old
// .online marker even though the Ruijie switch immediately closes the port.
// Re-check quickly after replug and trigger prompt-free .reauth if still offline.
- (void)scheduleReauthCheckAfterCableReplug {
    NSUInteger gen = ++self.replugGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kLinkSettleDelay * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (gen != self.replugGeneration) {
            return;
        }
        if (!self.userWantsConnected || self.starting || self.stopping || self.asleep
            || ![self miniEAPRunning] || ![self onlineMarkerPresent] || self.networkVerified) {
            return;
        }
        self.interfaceCacheValid = NO;
        NSString *iface = [self effectiveInterfaceName];
        if (!iface.length || ![NetworkHelper isInterfaceActive:iface]) {
            return;
        }
        [self appendAppLog:[NSString stringWithFormat:@"检测到网线重新接入（%@），立即触发免弹窗重新认证", iface]];
        [self requestInPlaceReauthWithDHCP:NO];
    });
}

- (void)resetConnectivityTracking {
    self.onlineSinceUptime = 0;
    self.networkVerified = NO;
    self.probeFailures = 0;
    self.ticksSinceProbe = 0;
    self.probeGeneration++; // Drop any probe still in flight for the old session
    self.probeInFlight = NO;
}

- (void)trackConnectivityOnline:(BOOL)online interface:(NSString *)iface ip:(NSString *)ip {
    if (!online) {
        if (self.onlineSinceUptime > 0 || self.networkVerified) {
            [self resetConnectivityTracking];
        }
        return;
    }
    if (self.onlineSinceUptime <= 0) {
        self.onlineSinceUptime = RGMonotonicNow();
        self.ticksSinceProbe = kVerifiedProbeTicks; // Probe right away
    }

    // No usable address yet: DHCP is still running (or stuck on a self-assigned
    // 169.254 address from before the port opened). No point probing.
    BOOL hasAddress = ip.length > 0 && ![NetworkHelper isLinkLocalIPv4:ip];
    if (!hasAddress) {
        [self markNetworkUnverified];
    } else if (!self.probeInFlight
               && (!self.networkVerified || self.probeFailures > 0 || ++self.ticksSinceProbe >= kVerifiedProbeTicks)) {
        self.ticksSinceProbe = 0;
        self.probeInFlight = YES;
        NSUInteger generation = self.probeGeneration;
        NSString *probeIface = [iface copy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            BOOL reachable = [NetworkHelper probeReachabilityOnInterface:probeIface];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (generation != self.probeGeneration) return;
                self.probeInFlight = NO;
                [self handleProbeResult:reachable];
            });
        });
    }
    [self autoRepairIfStuck];
}

- (void)handleProbeResult:(BOOL)reachable {
    if (reachable) {
        BOOL changed = !self.networkVerified;
        self.networkVerified = YES;
        self.probeFailures = 0;
        self.autoRepairUsed = NO; // Working again; a later breakage may repair again
        if (changed) [self updateStatus];
        return;
    }
    if (self.networkVerified) {
        [self appendAppLog:[NSString stringWithFormat:@"外网探测失败（连续第 %ld 次）", (long)self.probeFailures + 1]];
    }
    if (self.networkVerified && ++self.probeFailures < kProbeFailuresBeforeOffline) {
        return; // One lost probe while verified is not an outage
    }
    if (self.networkVerified) {
        [self markNetworkUnverified];
        [self updateStatus];
    }
}

// A session that was working and then lost its address or reachability gets a
// fresh grace period from now, not from when it first authenticated hours ago -
// otherwise a routine DHCP renewal would trigger an instant auto-repair.
- (void)markNetworkUnverified {
    if (!self.networkVerified) return;
    self.networkVerified = NO;
    self.probeFailures = 0;
    self.onlineSinceUptime = RGMonotonicNow();
}

// The "connected but nothing works until I stop and start again" case: do that
// stop/start for the user, once per breakage. When minieap is already up on the
// same interface, this uses the prompt-free .reauth control file.
- (void)autoRepairIfStuck {
    if (self.networkVerified || self.onlineSinceUptime <= 0 || self.autoRepairUsed) return;
    if ((RGMonotonicNow() - self.onlineSinceUptime) < kOnlineVerifyGrace) return;
    if (!self.userWantsConnected || self.starting || self.stopping || self.asleep) return;
    self.autoRepairUsed = YES;
    [self appendAppLog:[NSString stringWithFormat:@"已认证 %.0f 秒仍无法访问网络，自动修复网络并重连", kOnlineVerifyGrace]];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self startAuthWithNetworkRepair:YES];
    });
}

// minieap retries on its own now, so it only exits by itself once the server
// has rejected it kMiniEAPMaxFailures times in a row (or the interface vanished).
// Relaunching from here would cost another administrator prompt each time, so
// tell the user instead - except right after wake, when they are at the machine
// anyway and the exit was most likely the sleep itself.
- (void)handlePossibleUnexpectedExitWithRunning:(BOOL)isRunningNow wasRunning:(BOOL)wasRunning {
    BOOL diedOnItsOwn = wasRunning && !isRunningNow
        && !self.starting && !self.stopping;
    if (!diedOnItsOwn || !self.userWantsConnected) {
        return;
    }
    // The exit can be noticed before the wake notification arrives (a timer or
    // link-change callback firing first on wake, or during a dark wake), so an
    // exit seen while still "asleep" waits for the wake instead of alerting.
    if (self.asleep) {
        self.reconnectOnWake = YES;
        return;
    }
    BOOL justWoke = self.lastWakeUptime > 0 && (RGMonotonicNow() - self.lastWakeUptime) < kWakeGraceWindow;
    if (justWoke) {
        [self scheduleWakeReconnect];
        return;
    }

    // If the running Ethernet interface disappeared or lost link (e.g. USB
    // adapter/dock unplugged), wait silently for replug instead of blaming
    // credentials or disabling auto-reconnect.
    self.interfaceCacheValid = NO;
    NSString *runningIface = [[NSUserDefaults standardUserDefaults] stringForKey:PrefRunningInterface];
    NSString *checkIface = runningIface.length > 0 ? runningIface : [self effectiveInterfaceName];
    BOOL runningLinkUp = checkIface.length > 0 && [NetworkHelper isInterfaceActive:checkIface];
    if (!runningLinkUp) {
        [self enterWaitingForWiredLinkWithReason:@"有线网卡或网线已断开，认证进程已停止并进入待命状态（重新接入后自动重连）"
                                        updateUI:NO];
        return;
    }

    self.userWantsConnected = NO;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self showMessage:[self messageWithLoggedProblem:@"认证进程多次重试后已退出，请检查网线和账号密码，然后手动点“启动认证”。"]];
    });
}

#pragma mark - Process Inspection

- (pid_t)pidFromPidFile {
    int open_flags = O_RDONLY;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
    int pid_fd = open([self pidFile].fileSystemRepresentation, open_flags);
    if (pid_fd < 0) {
        return 0;
    }
    struct stat info;
    if (fstat(pid_fd, &info) != 0 || (info.st_mode & S_IFMT) != S_IFREG) {
        close(pid_fd);
        return 0;
    }
    char pid_buffer[32];
    ssize_t length = read(pid_fd, pid_buffer, sizeof(pid_buffer) - 1);
    close(pid_fd);
    if (length <= 0) {
        return 0;
    }
    pid_buffer[length] = '\0';
    NSString *pidText = [[NSString alloc] initWithBytes:pid_buffer length:(NSUInteger)length encoding:NSUTF8StringEncoding];
    NSString *trimmed = [pidText stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0
        || [trimmed rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location != NSNotFound) {
        return 0;
    }
    NSInteger pid = trimmed.integerValue;
    return (pid > 0 && pid <= INT_MAX) ? (pid_t)pid : 0;
}

// minieap runs as root (started via "administrator privileges"), while this app
// runs as the normal user. sysctl(KERN_PROC_PID) reads public process-table info
// and works across the privilege gap without shelling out.
- (pid_t)miniEAPProcessID {
    pid_t pid = [self pidFromPidFile];
    if (pid <= 0) {
        return 0;
    }
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    struct kinfo_proc info;
    size_t len = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (sysctl(mib, 4, &info, &len, NULL, 0) != 0 || len == 0) {
        return 0;
    }
    return strcmp(info.kp_proc.p_comm, "minieap") == 0 ? pid : 0;
}

- (BOOL)miniEAPRunning {
    return [self miniEAPProcessID] > 0;
}

// A process being alive only means it is negotiating (or retrying); minieap only
// touches this marker once EAP-Success actually lands, and removes it the moment
// it is no longer sure it is online. Always pair with -miniEAPRunning.
- (BOOL)onlineMarkerPresent {
    int open_flags = O_RDONLY;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
    int fd = open([self onlineMarkerFile].fileSystemRepresentation, open_flags);
    if (fd < 0) {
        return NO;
    }
    struct stat info;
    BOOL isRegular = (fstat(fd, &info) == 0) && ((info.st_mode & S_IFMT) == S_IFREG);
    close(fd);
    return isRegular;
}

#pragma mark - Start / Stop / Repair Actions

- (void)startAuth {
    self.autoRepairUsed = NO;
    [self startAuthWithNetworkRepair:NO];
}

- (void)autoStartIfNeeded {
    if ([self miniEAPRunning]) {
        self.userWantsConnected = YES;
        self.waitingForWiredLink = NO;
        [self updateStatus];
        return;
    }
    self.userWantsConnected = YES;
    [self refreshInterfaceList];
    NSString *iface = [self effectiveInterfaceName];
    BOOL linkUp = iface.length > 0 && [NetworkHelper isInterfaceActive:iface];
    if (linkUp) {
        [self startAuthWithNetworkRepair:NO];
    } else {
        // Away from the dorm or USB dock still enumerating after login: stay
        // silent without popping an error or admin prompt, and auto-start as
        // soon as an Ethernet link comes up.
        [self enterWaitingForWiredLinkWithReason:@"启动时未检测到已插线的有线网卡，进入待命状态（插入网线后自动认证）"];
    }
}

- (void)repairAndReconnect {
    self.autoRepairUsed = NO;
    [self startAuthWithNetworkRepair:YES];
}

- (void)startAuthWithNetworkRepair:(BOOL)repairNetwork {
    [self startAuthWithNetworkRepair:repairNetwork allowInPlace:YES];
}

// While minieap is already running on the right interface, ask it via
// "<pidfile>.reauth" or "<pidfile>.reauth-dhcp" to log off and re-authenticate
// in place without popping an administrator prompt. Falls back to the admin
// restart if minieap doesn't react.
- (BOOL)requestInPlaceReauthWithDHCP:(BOOL)renewDHCP {
    NSString *runningIface = [[NSUserDefaults standardUserDefaults] stringForKey:PrefRunningInterface];
    self.interfaceCacheValid = NO;
    NSString *currentIface = [self effectiveInterfaceName];
    NSString *suffix = renewDHCP ? ReauthDHCPRequestSuffix : ReauthRequestSuffix;
    NSString *reqPath = [self requestFileWithSuffix:suffix];
    if (!runningIface.length || ![runningIface isEqualToString:currentIface]
        || ![self miniEAPRunning] || ![AdminRunner writeControlRequestAtPath:reqPath]) {
        return NO;
    }
    [self appendAppLog:[NSString stringWithFormat:@"向运行中的 minieap 发送免弹窗%@请求（网卡 %@）",
                        renewDHCP ? @"修复重认证（含刷新 DHCP）" : @"重认证", currentIface]];
    [self markStartingWithAuthorization:NO];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL taken = [AdminRunner waitForFileRemovalAtPath:reqPath timeout:kReauthRequestTimeout];
        if (!taken) {
            // An older minieap that does not poll for this request suffix
            [self removeRequestFileWithSuffix:suffix];
        }
        BOOL running = [self miniEAPRunning];
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL stopAfterStart = self.stopRequestedWhileStarting;
            BOOL quitAfterStop = self.terminatingAfterStop;
            self.starting = NO;
            self.wasRunningLastTick = running;
            if (stopAfterStart) {
                self.stopRequestedWhileStarting = NO;
                [self stopAuthThenQuit:quitAfterStop force:YES];
                return;
            }
            if (!taken || !running) {
                [self appendAppLog:@"免弹窗重认证未获响应，回退至管理员授权重启"];
                [self startAuthWithNetworkRepair:YES allowInPlace:NO];
                return;
            }
            [self updateStatus];
        });
    });
    return YES;
}

- (void)startAuthWithNetworkRepair:(BOOL)repairNetwork allowInPlace:(BOOL)allowInPlace {
    if (self.starting) {
        return;
    }
    self.userWantsConnected = YES;
    self.waitingForWiredLink = NO;
    self.linkResumePending = NO;
    self.linkResumeGeneration++;
    pid_t oldPid = [self miniEAPProcessID];
    if (!repairNetwork && oldPid > 0) {
        [self updateStatus];
        return;
    }
    if (repairNetwork && allowInPlace && [self requestInPlaceReauthWithDHCP:YES]) {
        return;
    }
    if (![self minieapPath].length) {
        [self showMessage:@"应用内认证组件缺失，请重新构建应用。"];
        return;
    }
    [self rotateLogsIfNeeded];
    if (![self runtimePathsAreSafe]) {
        [self showMessage:@"认证运行目录或文件不安全，请检查应用支持目录后重试。"];
        return;
    }

    NSString *iface = [self effectiveInterfaceName];
    if (!iface.length) {
        [self refreshInterfaceList];
        iface = [self effectiveInterfaceName];
    }
    if (!iface.length) {
        [self showMessage:@"未检测到任何以太网接口，请先插上网线或外接网卡/扩展坞后再试。"];
        return;
    }
    if (![AdminRunner isSafeInterfaceName:iface]) {
        [self showMessage:[NSString stringWithFormat:@"网卡名 %@ 含有异常字符，已拒绝启动认证。", iface]];
        return;
    }

    NSDictionary<NSString *, NSString *> *credentials = [self credentialsOrPrompt];
    if (!credentials) {
        self.userWantsConnected = NO;
        [self showMessage:@"没有保存校园网账号密码，未启动认证。"];
        [self updateStatus];
        return;
    }

    if (![AdminRunner writePassword:credentials[@"password"] toPath:[self passwordFile]]) {
        [self showMessage:@"无法写入临时密码文件（密码不能包含换行符），未启动认证。"];
        return;
    }

    // Snapshot previous verified state so cancelling a repair prompt restores it cleanly.
    BOOL wasVerified = self.networkVerified;
    NSTimeInterval prevOnlineSince = self.onlineSinceUptime;
    [self markStartingWithAuthorization:YES];
    NSString *command = [self startCommandWithUser:credentials[@"username"] interface:iface repairNetwork:repairNetwork];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary<NSString *, id> *result = [AdminRunner runAdminShell:command timeout:kAdminPromptTimeout];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.awaitingAuthorization = NO;
            [self updateStatus];
        });
        // The root script deletes it after reading; this covers a cancelled prompt.
        unlink([self passwordFile].fileSystemRepresentation);

        BOOL shellOK = [result[@"ok"] boolValue];
        BOOL canceled = [result[@"canceled"] boolValue];
        pid_t newPid = 0;
        if (shellOK) {
            newPid = [self waitForMiniEAPRunningWithTimeout:(repairNetwork ? 8.0 : 4.0)
                                               excludingPID:(repairNetwork ? oldPid : 0)];
        }
        pid_t currentPid = newPid > 0 ? newPid : [self miniEAPProcessID];

        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL stopAfterStart = self.stopRequestedWhileStarting;
            BOOL quitAfterStop = self.terminatingAfterStop;
            self.starting = NO;
            self.awaitingAuthorization = NO;
            // Baseline for the next tick's exit detection is the process actually
            // alive now, not whatever an earlier tick saw before the start.
            self.wasRunningLastTick = (currentPid > 0);

            if (stopAfterStart) {
                self.lastStartError = nil;
                self.stopRequestedWhileStarting = NO;
                [self stopAuthThenQuit:quitAfterStop force:(currentPid > 0)];
                return;
            }

            if (shellOK && newPid > 0) {
                self.lastStartError = nil;
                [[NSUserDefaults standardUserDefaults] setObject:iface forKey:PrefRunningInterface];
            } else if (shellOK) {
                // The script only backgrounds minieap, so "ok" says nothing about
                // whether it survived its own startup (bad interface, pcap error).
                self.lastStartError = @"认证进程启动后立即退出";
                self.userWantsConnected = NO;
                [self showMessage:[self messageWithLoggedProblem:@"认证进程启动后立即退出了，详细信息可在菜单里“打开日志文件夹”查看。"]];
            } else if (canceled) {
                self.lastStartError = nil;
                if (oldPid > 0 && currentPid == oldPid) {
                    // User cancelled a repair prompt while the old session is still alive.
                    self.networkVerified = wasVerified;
                    self.onlineSinceUptime = prevOnlineSince;
                } else {
                    self.userWantsConnected = (currentPid > 0);
                }
            } else {
                self.lastStartError = result[@"message"] ?: @"未知错误";
                if (oldPid > 0 && currentPid == oldPid) {
                    self.networkVerified = wasVerified;
                    self.onlineSinceUptime = prevOnlineSince;
                } else {
                    self.userWantsConnected = (currentPid > 0);
                }
                [self showMessage:[NSString stringWithFormat:@"启动暂未成功：%@", self.lastStartError]];
            }
            [self updateStatus];
        });
    });
}

- (void)stopAuth {
    [self stopAuthThenQuit:NO];
}

- (void)stopAuthThenQuit:(BOOL)quitAfterStop {
    [self stopAuthThenQuit:quitAfterStop force:NO];
}

- (void)stopAuthThenQuit:(BOOL)quitAfterStop force:(BOOL)force {
    if (self.stopping) {
        return;
    }
    if (self.starting) {
        self.stopRequestedWhileStarting = YES;
        self.terminatingAfterStop = self.terminatingAfterStop || quitAfterStop;
        [self updateStatus];
        return;
    }
    if (!force && ![self miniEAPRunning]) {
        self.userWantsConnected = NO;
        self.waitingForWiredLink = NO;
        self.linkResumePending = NO;
        self.linkResumeGeneration++;
        self.wasLinkDownWhileRunning = NO;
        if (quitAfterStop) {
            self.terminatingAfterStop = YES;
            [NSApp terminate:nil];
        } else {
            [self updateStatus];
        }
        return;
    }

    BOOL previousWant = self.userWantsConnected;
    self.userWantsConnected = NO;
    self.waitingForWiredLink = NO;
    self.linkResumePending = NO;
    self.linkResumeGeneration++;
    self.wasLinkDownWhileRunning = NO;
    self.stopping = YES;
    self.awaitingAuthorization = NO;
    [self updateStatus];
    NSString *command = [self stopCommand];
    NSString *stopReqPath = [self requestFileWithSuffix:StopRequestSuffix];
    BOOL requested = [self miniEAPRunning] && [AdminRunner writeControlRequestAtPath:stopReqPath];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        // minieap sends its Logoff and exits by itself on a stop request, so
        // stopping and quitting normally need no administrator prompt at all.
        BOOL stopped = requested && [self waitForMiniEAPStoppedWithTimeout:kStopRequestTimeout];
        NSDictionary<NSString *, id> *result = @{@"ok": @YES, @"canceled": @NO};
        if (!stopped) {
            [self removeRequestFileWithSuffix:StopRequestSuffix];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.awaitingAuthorization = YES;
                [self updateStatus];
            });
            result = [AdminRunner runAdminShell:command timeout:kAdminPromptTimeout];
            stopped = [result[@"ok"] boolValue]
                ? [self waitForMiniEAPStoppedWithTimeout:3.0]
                : ![self miniEAPRunning];
        }
        BOOL shellOK = [result[@"ok"] boolValue];
        BOOL canceled = [result[@"canceled"] boolValue];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.stopping = NO;
            self.awaitingAuthorization = NO;
            if (!stopped || !shellOK) {
                self.terminatingAfterStop = NO;
                if (!stopped) {
                    self.userWantsConnected = previousWant;
                }
                if (!canceled) {
                    [self showMessage:[NSString stringWithFormat:@"停止失败：%@", result[@"message"] ?: @"未知错误"]];
                }
                [self updateStatus];
                return;
            }
            [[NSUserDefaults standardUserDefaults] removeObjectForKey:PrefRunningInterface];
            [self prepareDirectories];
            if (quitAfterStop) {
                self.terminatingAfterStop = YES;
                [NSApp terminate:nil];
            } else {
                [self updateStatus];
            }
        });
    });
}

- (NSString *)stopCommand {
    // Give minieap up to ~2s to exit on its own after SIGINT before force-killing it.
    // It needs that time to send an EAPOL-Logoff to the server on the way out; a
    // SIGKILL skips that entirely and leaves a stale session for the server to
    // reject the *next* login attempt against, until its own timeout clears it.
    NSString *pidFilePath = [AdminRunner shellQuote:[self pidFile]];
    return [NSString stringWithFormat:
        @"/usr/bin/killall -INT minieap >/dev/null 2>&1 || true\n"
         "for i in 1 2 3 4 5 6 7 8; do\n"
         "  MINIEAP_PID=\"\"\n"
         "  read MINIEAP_PID < %@ 2>/dev/null || true\n"
         "  if [ -z \"$MINIEAP_PID\" ] || ! /bin/kill -0 \"$MINIEAP_PID\" 2>/dev/null; then\n"
         "    if ! /usr/bin/pgrep -x minieap >/dev/null 2>&1; then break; fi\n"
         "  fi\n"
         "  /bin/sleep 0.25\n"
         "done\n"
         "/usr/bin/killall -KILL minieap >/dev/null 2>&1 || true\n",
        pidFilePath];
}

- (void)markStartingWithAuthorization:(BOOL)needsAuth {
    self.starting = YES;
    self.awaitingAuthorization = needsAuth;
    self.lastStartError = nil;
    [self resetConnectivityTracking];
    [self updateStatus];
}

- (pid_t)waitForMiniEAPRunningWithTimeout:(NSTimeInterval)timeout excludingPID:(pid_t)oldPid {
    NSTimeInterval deadline = RGMonotonicNow() + timeout;
    while (RGMonotonicNow() < deadline) {
        pid_t pid = [self miniEAPProcessID];
        if (pid > 0 && pid != oldPid) {
            return pid;
        }
        [NSThread sleepForTimeInterval:0.1];
    }
    pid_t pid = [self miniEAPProcessID];
    return (pid > 0 && pid != oldPid) ? pid : 0;
}

- (BOOL)waitForMiniEAPStoppedWithTimeout:(NSTimeInterval)timeout {
    NSTimeInterval deadline = RGMonotonicNow() + timeout;
    while (RGMonotonicNow() < deadline) {
        if (![self miniEAPRunning]) {
            return YES;
        }
        [NSThread sleepForTimeInterval:0.1];
    }
    return ![self miniEAPRunning];
}

#pragma mark - Utility Actions & Credentials

- (void)openLogs {
    [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:[self logDir]]];
}

- (void)changeCredentials {
    NSDictionary<NSString *, NSString *> *credentials = [self promptCredentials];
    if (!credentials) {
        return;
    }
    OSStatus status = [KeychainHelper saveUsername:credentials[@"username"]
                                          password:credentials[@"password"]
                                           service:KeychainService
                                   usernameAccount:KeychainAccountUsername
                                   passwordAccount:KeychainAccountPassword];
    if (status != errSecSuccess) {
        [self showMessage:[NSString stringWithFormat:@"保存到钥匙串失败（错误码 %d），账号密码没有更新。", (int)status]];
        return;
    }
    if (![self miniEAPRunning] || self.starting || self.stopping) {
        [self showMessage:@"校园网账号密码已保存到 macOS 钥匙串。"];
        return;
    }
    // The running minieap still holds the old password; it only reads one at launch.
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = AppName;
    alert.informativeText = @"校园网账号密码已保存到 macOS 钥匙串。正在运行的认证仍在使用旧账号，要现在用新账号重新认证吗？";
    [alert addButtonWithTitle:@"立即重新认证"];
    [alert addButtonWithTitle:@"稍后"];
    if ([alert runModal] == NSAlertFirstButtonReturn) {
        self.autoRepairUsed = NO;
        [self startAuthWithNetworkRepair:YES allowInPlace:NO];
    }
}

- (void)quit {
    [self stopAuthThenQuit:YES];
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(__unused NSApplication *)sender {
    if (self.poweringOff || (self.terminatingAfterStop && !self.starting && !self.stopping)) {
        return NSTerminateNow;
    }
    [self stopAuthThenQuit:YES];
    return NSTerminateCancel;
}

- (NSDictionary<NSString *, NSString *> *)credentialsOrPrompt {
    NSString *username = [KeychainHelper loadValueForService:KeychainService account:KeychainAccountUsername];
    NSString *password = [KeychainHelper loadValueForService:KeychainService account:KeychainAccountPassword];
    if (username.length > 0 && password.length > 0) {
        return @{@"username": username, @"password": password};
    }
    NSDictionary<NSString *, NSString *> *credentials = [self promptCredentials];
    if (!credentials) {
        return nil;
    }
    OSStatus status = [KeychainHelper saveUsername:credentials[@"username"]
                                          password:credentials[@"password"]
                                           service:KeychainService
                                   usernameAccount:KeychainAccountUsername
                                   passwordAccount:KeychainAccountPassword];
    if (status != errSecSuccess) {
        [self showMessage:[NSString stringWithFormat:@"保存到钥匙串失败（错误码 %d），本次仍会用刚输入的账号密码连接，下次需要重新输入。", (int)status]];
    }
    return credentials;
}

- (NSDictionary<NSString *, NSString *> *)promptCredentials {
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"校园网账号密码";
    alert.informativeText = @"第一次输入后会保存到 macOS 钥匙串（支持 ⌘V 粘贴）。";
    [alert addButtonWithTitle:@"保存"];
    [alert addButtonWithTitle:@"取消"];

    NSView *view = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 300, 58)];
    NSTextField *userField = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 34, 300, 24)];
    NSSecureTextField *passField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 300, 24)];
    userField.placeholderString = @"校园网账号";
    passField.placeholderString = @"校园网密码";
    NSString *savedUser = [KeychainHelper loadValueForService:KeychainService account:KeychainAccountUsername];
    userField.stringValue = savedUser ?: DefaultCampusUser;
    [view addSubview:userField];
    [view addSubview:passField];
    alert.accessoryView = view;
    [alert layout];
    alert.window.initialFirstResponder = userField.stringValue.length > 0 ? passField : userField;

    NSModalResponse response = [alert runModal];
    NSString *trimmedUser = [userField.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *password = passField.stringValue;
    if (response != NSAlertFirstButtonReturn || trimmedUser.length == 0 || password.length == 0) {
        return nil;
    }
    return @{@"username": trimmedUser, @"password": password};
}

- (NSString *)startCommandWithUser:(NSString *)user interface:(NSString *)iface repairNetwork:(BOOL)repairNetwork {
    NSString *quotedIface = [AdminRunner shellQuote:iface];
    NSString *networkRepairPrefix = repairNetwork ? [NSString stringWithFormat:
        @"/usr/sbin/ipconfig set %@ DHCP >/dev/null 2>&1 || true\n"
         "/bin/sleep 0.3\n"
         "export MINIEAP_FORCE_DHCP=1\n",
        quotedIface
    ] : @"";
    NSString *passwordFile = [AdminRunner shellQuote:[self passwordFile]];
    // Run by minieap (root) right after 1st EAP-Success. Only renew DHCP when
    // the interface has no usable lease (empty or 169.254.x.x) or when an
    // explicit repair set MINIEAP_FORCE_DHCP=1 — avoiding pointless route flaps
    // that drop active Clash/Mihomo proxy connections when the lease is valid.
    NSString *dhcpScript = [NSString stringWithFormat:
        @"(/bin/sleep 1;ip=$(/usr/sbin/ipconfig getifaddr %@ 2>/dev/null||true);"
         "if [ \"${MINIEAP_FORCE_DHCP:-0}\" = \"1\" ]||[ -z \"$ip\" ]||[ \"${ip#169.254.}\" != \"$ip\" ];then "
         "/usr/sbin/ipconfig set %@ DHCP;fi;/bin/sleep 8;"
         "ip=$(/usr/sbin/ipconfig getifaddr %@ 2>/dev/null||true);"
         "case \"$ip\" in ''|169.254.*)/usr/sbin/ipconfig set %@ DHCP;;esac)>/dev/null 2>&1 &",
        quotedIface, quotedIface, quotedIface, quotedIface];

    // 启动前先无条件清理旧进程，防止冲突
    return [NSString stringWithFormat:
        @"%@"
        "%@"
        "MINIEAP_PASSWORD=''\n"
        "if [ -f %@ ] && [ ! -L %@ ]; then IFS= read -r MINIEAP_PASSWORD < %@ || true; fi\n"
        "/bin/rm -f %@\n"
        "if [ -z \"$MINIEAP_PASSWORD\" ]; then echo '无法读取临时密码文件' >&2; exit 1; fi\n"
        "export MINIEAP_PASSWORD\n"
        "export MINIEAP_REQUIRE_EXISTING_FILES=1\n"
        "%@ --if-impl libpcap --module rjv3 -u %@ --password-env MINIEAP_PASSWORD -n %@ -a 1 -d 2 --heartbeat 30 --logoff-first --max-fail %ld --max-retries 0 --wait-after-fail %ld --version-str %@ --rj-option %@ --fake-dns1 %@ --fake-dns2 %@ --dhcp-script %@ --daemonize 3 --log-file %@ --pid-file %@ --conf-file /dev/null >/dev/null 2>&1 &\n",
        [self stopCommand],
        networkRepairPrefix,
        passwordFile, passwordFile, passwordFile,
        passwordFile,
        [AdminRunner shellQuote:[self minieapPath]],
        [AdminRunner shellQuote:user],
        quotedIface,
        (long)kMiniEAPMaxFailures,
        (long)kMiniEAPWaitAfterFailSeconds,
        [AdminRunner shellQuote:VersionString],
        [AdminRunner shellQuote:ServiceHex],
        [AdminRunner shellQuote:DNS1],
        [AdminRunner shellQuote:DNS2],
        [AdminRunner shellQuote:dhcpScript],
        [AdminRunner shellQuote:[self logFile]],
        [AdminRunner shellQuote:[self pidFile]]
    ];
}

- (void)showMessage:(NSString *)message {
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = AppName;
    alert.informativeText = message;
    [alert runModal];
}

- (NSString *)timestamp {
    static NSDateFormatter *formatter = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        formatter = [[NSDateFormatter alloc] init];
        formatter.dateFormat = @"yyyyMMdd-HHmmss";
    });
    return [formatter stringFromDate:[NSDate date]];
}

@end

static BOOL RGAnotherInstanceIsRunning(void) {
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier;
    if (bundleID.length == 0) {
        return NO;
    }
    pid_t myPid = getpid();
    NSArray<NSRunningApplication *> *running = [NSRunningApplication runningApplicationsWithBundleIdentifier:bundleID];
    for (NSRunningApplication *app in running) {
        if (app.processIdentifier != myPid && !app.terminated) {
            return YES;
        }
    }
    return NO;
}

int main(void) {
    @autoreleasepool {
        if (RGAnotherInstanceIsRunning()) {
            return 0;
        }
        NSApplication *app = [NSApplication sharedApplication];
        AppDelegate *delegate = [[AppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
