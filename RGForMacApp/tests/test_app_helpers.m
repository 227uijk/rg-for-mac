#import <Foundation/Foundation.h>
#include <assert.h>
#include <sys/stat.h>
#include <unistd.h>

#import "../AdminRunner.h"
#import "../NetworkHelper.h"

static void testQuotingAndValidation(void) {
    assert([[AdminRunner shellQuote:@"en6"] isEqualToString:@"'en6'"]);
    assert([[AdminRunner shellQuote:@"a'b"] isEqualToString:@"'a'\\''b'"]);
    assert([[AdminRunner shellQuote:@""] isEqualToString:@"''"]);

    assert([[AdminRunner appleScriptQuote:@"hello"] isEqualToString:@"\"hello\""]);
    assert([[AdminRunner appleScriptQuote:@"a\"b\\c\nd\re"] isEqualToString:@"\"a\\\"b\\\\c\\nd\\re\""]);

    assert([AdminRunner isSafeInterfaceName:@"en0"]);
    assert([AdminRunner isSafeInterfaceName:@"en12"]);
    assert(![AdminRunner isSafeInterfaceName:@""]);
    assert(![AdminRunner isSafeInterfaceName:nil]);
    assert(![AdminRunner isSafeInterfaceName:@"en0; rm -rf /"]);
    assert(![AdminRunner isSafeInterfaceName:@"en0$(id)"]);
    assert(![AdminRunner isSafeInterfaceName:@"en0_bad"]);
    assert(![AdminRunner isSafeInterfaceName:@"interfaceslongerthanifnamsiz123456"]);
}

static void testLinkLocalAndBestInterface(void) {
    assert([NetworkHelper isLinkLocalIPv4:@"169.254.1.2"]);
    assert(![NetworkHelper isLinkLocalIPv4:@"10.10.1.2"]);
    assert(![NetworkHelper isLinkLocalIPv4:@""]);
    assert(![NetworkHelper isLinkLocalIPv4:nil]);

    NetworkInterfaceInfo *inactive = [[NetworkInterfaceInfo alloc] init];
    inactive.bsdName = @"en4";
    inactive.displayName = @"Dock";
    inactive.isActive = NO;
    inactive.ipv4Address = nil;

    NetworkInterfaceInfo *activeLinkLocal = [[NetworkInterfaceInfo alloc] init];
    activeLinkLocal.bsdName = @"en5";
    activeLinkLocal.displayName = @"USB 1";
    activeLinkLocal.isActive = YES;
    activeLinkLocal.ipv4Address = @"169.254.10.20";

    NetworkInterfaceInfo *activeRoutable = [[NetworkInterfaceInfo alloc] init];
    activeRoutable.bsdName = @"en6";
    activeRoutable.displayName = @"USB 2";
    activeRoutable.isActive = YES;
    activeRoutable.ipv4Address = @"10.20.30.40";

    NSArray<NetworkInterfaceInfo *> *list = @[inactive, activeLinkLocal, activeRoutable];

    // Auto mode prefers active interface with non-link-local IPv4
    NetworkInterfaceInfo *autoPick = [NetworkHelper bestEthernetInterfaceFromList:list preferred:@"auto"];
    assert([autoPick.bsdName isEqualToString:@"en6"]);

    // Explicit preference is honored when present
    NetworkInterfaceInfo *manualPick = [NetworkHelper bestEthernetInterfaceFromList:list preferred:@"en4"];
    assert([manualPick.bsdName isEqualToString:@"en4"]);

    // Missing preferred interface falls back to best active
    NetworkInterfaceInfo *fallbackPick = [NetworkHelper bestEthernetInterfaceFromList:list preferred:@"en99"];
    assert([fallbackPick.bsdName isEqualToString:@"en6"]);

    // Empty list returns nil safely
    assert([NetworkHelper bestEthernetInterfaceFromList:@[] preferred:@"auto"] == nil);
}

static void testPasswordAndPathSafety(void) {
    NSString *tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:
                        [NSString stringWithFormat:@"rgformac-test-%@", NSUUID.UUID.UUIDString]];
    NSFileManager *fm = [NSFileManager defaultManager];
    assert([AdminRunner ensureCurrentUserPath:tmpDir mode:S_IFDIR]);
    assert([AdminRunner isCurrentUserPath:tmpDir mode:S_IFDIR]);

    // Password file must be created with 0600 permissions and exact content
    NSString *secretPath = [tmpDir stringByAppendingPathComponent:@"minieap.secret"];
    assert([AdminRunner writePassword:@"P@ss'word\"123" toPath:secretPath]);
    struct stat st;
    assert(lstat(secretPath.fileSystemRepresentation, &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    NSString *readBack = [NSString stringWithContentsOfFile:secretPath encoding:NSUTF8StringEncoding error:nil];
    assert([readBack isEqualToString:@"P@ss'word\"123"]);

    // Passwords with embedded newlines or empty strings are rejected
    assert(![AdminRunner writePassword:@"line1\nline2" toPath:secretPath]);
    assert(![AdminRunner writePassword:@"" toPath:secretPath]);

    // Symlink at target path must be quarantined and replaced by ensureCurrentUserPath
    NSString *realFile = [tmpDir stringByAppendingPathComponent:@"real.txt"];
    assert([@"keep" writeToFile:realFile atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    NSString *linkPath = [tmpDir stringByAppendingPathComponent:@"minieap.log"];
    assert(symlink(realFile.fileSystemRepresentation, linkPath.fileSystemRepresentation) == 0);
    assert(![AdminRunner isRegularPath:linkPath]);
    assert([AdminRunner ensureCurrentUserPath:linkPath mode:S_IFREG]);
    assert([AdminRunner isCurrentUserPath:linkPath mode:S_IFREG]);

    // Control request creation & removal detection
    NSString *reqPath = [tmpDir stringByAppendingPathComponent:@"minieap.pid.stop"];
    assert([AdminRunner writeControlRequestAtPath:reqPath]);
    assert([AdminRunner isRegularPath:reqPath]);
    assert(![AdminRunner waitForFileRemovalAtPath:reqPath timeout:0.15]);
    unlink(reqPath.fileSystemRepresentation);
    assert([AdminRunner waitForFileRemovalAtPath:reqPath timeout:0.2]);

    // Log parsing picks the latest [E]/[W] line from the CURRENT run even when
    // earlier lines contain legacy raw GBK bytes, and stops at the run separator.
    NSString *logPath = [tmpDir stringByAppendingPathComponent:@"sample.log"];
    NSMutableData *mixedLog = [NSMutableData data];
    const uint8_t legacyGbkLine[] = {
        '[', '2', '0', '2', '6', '/', '1', '1', '/', '1', '4', ']', '[', 'I', ']', ' ',
        0xd3, 0xd0, 0xcf, 0xdf, '1', 'x', 0xc9, 0xcf, 0xcd, 0xf8, '\n' // "有线1x上网" in GBK
    };
    [mixedLog appendBytes:legacyGbkLine length:sizeof(legacyGbkLine)];
    NSString *oldRunErr = @"[2026/12/02 22:43:35][E] 发送 EAPoL-Logoff 包时出现错误\n"
                           "[2026/12/20 19:17:44][I] ========================\n"
                           "[2026/12/20 19:17:44][I] MiniEAP 0.93已启动\n"
                           "[2026/12/20 19:17:46][E] 账号或密码错误，请核对后重试\n";
    [mixedLog appendData:[oldRunErr dataUsingEncoding:NSUTF8StringEncoding]];
    assert([mixedLog writeToFile:logPath atomically:YES]);
    NSString *problem = [AdminRunner lastLoggedProblemInFile:logPath];
    assert([problem isEqualToString:@"账号或密码错误，请核对后重试"]);

    // If the latest run had no [E]/[W] lines (e.g. abrupt crash), do not surface
    // a stale error from a prior run before the separator.
    NSString *cleanNewRun = @"[2026/12/20 19:18:00][I] ========================\n"
                             "[2026/12/20 19:18:00][I] MiniEAP 0.93已启动\n";
    [mixedLog appendData:[cleanNewRun dataUsingEncoding:NSUTF8StringEncoding]];
    assert([mixedLog writeToFile:logPath atomically:YES]);
    assert([AdminRunner lastLoggedProblemInFile:logPath] == nil);

    // App timeline log appending
    NSString *appLogPath = [tmpDir stringByAppendingPathComponent:@"app.log"];
    [AdminRunner appendAppLogLine:@"状态：已连接 (PID: 1234)" toLogFile:appLogPath logDir:tmpDir];
    NSString *appLogContent = [NSString stringWithContentsOfFile:appLogPath encoding:NSUTF8StringEncoding error:nil];
    assert([appLogContent containsString:@"状态：已连接 (PID: 1234)"]);

    // Cleanup
    [fm removeItemAtPath:tmpDir error:nil];
}

int main(void) {
    @autoreleasepool {
        testQuotingAndValidation();
        testLinkLocalAndBestInterface();
        testPasswordAndPathSafety();
    }
    return 0;
}
