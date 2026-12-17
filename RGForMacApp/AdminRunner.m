#import "AdminRunner.h"
#import "CampusConfig.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <unistd.h>

@implementation AdminRunner

+ (BOOL)isSafeInterfaceName:(NSString *)iface {
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"];
    return iface.length > 0 && iface.length < IFNAMSIZ
        && [iface rangeOfCharacterFromSet:allowed.invertedSet].location == NSNotFound;
}

+ (BOOL)isRegularPath:(NSString *)path {
    struct stat info;
    return lstat(path.fileSystemRepresentation, &info) == 0
        && (info.st_mode & S_IFMT) == S_IFREG;
}

+ (BOOL)isCurrentUserPath:(NSString *)path mode:(mode_t)expectedMode {
    struct stat info;
    if (lstat(path.fileSystemRepresentation, &info) != 0) {
        return NO;
    }
    return (info.st_mode & S_IFMT) == expectedMode && info.st_uid == getuid();
}

+ (BOOL)ensureCurrentUserPath:(NSString *)path mode:(mode_t)expectedMode {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![self isCurrentUserPath:path mode:expectedMode]) {
        struct stat info;
        if (lstat(path.fileSystemRepresentation, &info) == 0) {
            NSString *quarantinePath = [path stringByAppendingFormat:@".stale.%@", NSUUID.UUID.UUIDString];
            NSError *moveError = nil;
            if (![fm moveItemAtPath:path toPath:quarantinePath error:&moveError]) {
                NSLog(@"无法隔离不安全的运行路径 %@：%@", path, moveError);
                return NO;
            }
        }
        if (expectedMode == S_IFDIR) {
            if (![fm createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil]) {
                return NO;
            }
        } else if (![fm createFileAtPath:path contents:nil attributes:@{NSFilePosixPermissions: @0644}]) {
            return NO;
        }
    }
    return [self isCurrentUserPath:path mode:expectedMode];
}

// Hands the password to the root script through a 0600 file instead of the
// osascript command line, where any local user could catch it with `ps`.
+ (BOOL)writePassword:(NSString *)password toPath:(NSString *)path {
    if (password.length == 0 || path.length == 0) {
        return NO;
    }
    // Reject embedded newlines because the root shell reads it via `IFS= read -r`.
    if ([password rangeOfCharacterFromSet:[NSCharacterSet newlineCharacterSet]].location != NSNotFound) {
        return NO;
    }
    NSData *data = [password dataUsingEncoding:NSUTF8StringEncoding];
    if (!data || data.length == 0) {
        return NO;
    }
    const char *fsPath = path.fileSystemRepresentation;
    unlink(fsPath);
    int open_flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int fd = open(fsPath, open_flags, 0600);
    if (fd < 0) {
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = data.length;
    BOOL ok = YES;
    while (remaining > 0) {
        ssize_t written = write(fd, bytes, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            ok = NO;
            break;
        }
        bytes += written;
        remaining -= (size_t)written;
    }
    if (close(fd) != 0) {
        ok = NO;
    }
    if (!ok) {
        unlink(fsPath);
    }
    return ok;
}

+ (BOOL)writeControlRequestAtPath:(NSString *)path {
    if (path.length == 0) {
        return NO;
    }
    int open_flags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int fd = open(path.fileSystemRepresentation, open_flags, 0644);
    if (fd < 0) {
        return NO;
    }
    close(fd);
    return YES;
}

+ (BOOL)waitForFileRemovalAtPath:(NSString *)path timeout:(NSTimeInterval)timeout {
    const char *fsPath = path.fileSystemRepresentation;
    NSTimeInterval deadline = RGMonotonicNow() + timeout;
    struct stat info;
    while (RGMonotonicNow() < deadline) {
        if (lstat(fsPath, &info) != 0) {
            return YES;
        }
        [NSThread sleepForTimeInterval:0.1];
    }
    return lstat(fsPath, &info) != 0;
}

+ (NSString *)lastLoggedProblemInFile:(NSString *)logFilePath {
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:logFilePath];
    if (!handle) {
        return nil;
    }
    unsigned long long size = [handle seekToEndOfFile];
    unsigned long long window = 16 * 1024;
    [handle seekToFileOffset:(size > window ? size - window : 0)];
    NSData *data = [handle readDataToEndOfFile];
    [handle closeFile];
    if (data.length == 0) {
        return nil;
    }
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!text) {
        // The 16KB tail window may have sliced a UTF-8 sequence at its leading boundary:
        // drop up to 3 leading continuation bytes before falling back to Latin-1.
        const uint8_t *bytes = (const uint8_t *)data.bytes;
        NSUInteger skip = 0;
        while (skip < data.length && skip < 4 && (bytes[skip] & 0xC0) == 0x80) {
            skip++;
        }
        if (skip > 0 && skip < data.length) {
            NSData *aligned = [data subdataWithRange:NSMakeRange(skip, data.length - skip)];
            text = [[NSString alloc] initWithData:aligned encoding:NSUTF8StringEncoding];
        }
        if (!text) {
            text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
        }
        if (!text) {
            return nil;
        }
    }
    for (NSString *line in [[text componentsSeparatedByString:@"\n"] reverseObjectEnumerator]) {
        NSRange tag = [line rangeOfString:@"][E]"];
        if (tag.location == NSNotFound) {
            tag = [line rangeOfString:@"][W]"];
        }
        if (tag.location == NSNotFound) {
            continue;
        }
        NSString *message = [[line substringFromIndex:NSMaxRange(tag)]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (message.length > 0) {
            return message;
        }
    }
    return nil;
}

+ (void)appendAppLogLine:(NSString *)line toLogFile:(NSString *)logFilePath logDir:(NSString *)logDir {
    if (line.length == 0 || logFilePath.length == 0 || ![self isCurrentUserPath:logDir mode:S_IFDIR]) {
        return;
    }
    int open_flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int fd = open(logFilePath.fileSystemRepresentation, open_flags, 0644);
    if (fd < 0) {
        return;
    }
    static NSDateFormatter *formatter = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        formatter = [[NSDateFormatter alloc] init];
        formatter.dateFormat = @"yyyy-MM-dd HH:mm:ss";
    });
    NSString *stamp = nil;
    @synchronized (formatter) {
        stamp = [formatter stringFromDate:[NSDate date]];
    }
    NSString *entry = [NSString stringWithFormat:@"[%@] %@\n", stamp, line];
    NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = data.length;
    while (remaining > 0) {
        ssize_t written = write(fd, bytes, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            break;
        }
        bytes += written;
        remaining -= (size_t)written;
    }
    close(fd);
}

+ (NSString *)shellQuote:(NSString *)value {
    return [NSString stringWithFormat:@"'%@'", [value stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"]];
}

+ (NSString *)appleScriptQuote:(NSString *)value {
    NSString *escaped = [value stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"];
    escaped = [escaped stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
    escaped = [escaped stringByReplacingOccurrencesOfString:@"\r" withString:@"\\r"];
    escaped = [escaped stringByReplacingOccurrencesOfString:@"\n" withString:@"\\n"];
    return [NSString stringWithFormat:@"\"%@\"", escaped];
}

+ (BOOL)isUserCanceledError:(NSString *)message {
    if (message.length == 0) return NO;
    return [message containsString:@"(-128)"]
        || [message rangeOfString:@"User canceled" options:NSCaseInsensitiveSearch].location != NSNotFound
        || [message containsString:@"用户已取消"];
}

+ (NSDictionary<NSString *, id> *)runAdminShell:(NSString *)command timeout:(NSTimeInterval)timeout {
    NSString *script = [NSString stringWithFormat:@"do shell script %@ with administrator privileges",
                        [self appleScriptQuote:command]];
    NSTask *task = [[NSTask alloc] init];
    NSPipe *outputPipe = [NSPipe pipe];
    NSPipe *errorPipe = [NSPipe pipe];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/osascript"];
    task.arguments = @[@"-e", script];
    task.standardOutput = outputPipe;
    task.standardError = errorPipe;

    dispatch_semaphore_t doneSem = dispatch_semaphore_create(0);
    task.terminationHandler = ^(__unused NSTask *finishedTask) {
        dispatch_semaphore_signal(doneSem);
    };

    NSError *launchError = nil;
    if (![task launchAndReturnError:&launchError]) {
        return @{@"ok": @NO, @"canceled": @NO, @"message": launchError.localizedDescription ?: @"无法启动 osascript"};
    }

    // Drain stdout/stderr concurrently so large output can never deadlock the pipe.
    __block NSData *stdoutData = nil;
    __block NSData *stderrData = nil;
    dispatch_group_t ioGroup = dispatch_group_create();
    dispatch_queue_t ioQueue = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
    NSFileHandle *stdoutHandle = outputPipe.fileHandleForReading;
    NSFileHandle *stderrHandle = errorPipe.fileHandleForReading;

    dispatch_group_async(ioGroup, ioQueue, ^{
        stdoutData = [stdoutHandle readDataToEndOfFile];
    });
    dispatch_group_async(ioGroup, ioQueue, ^{
        stderrData = [stderrHandle readDataToEndOfFile];
    });

    dispatch_time_t waitUntil = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC));
    if (dispatch_semaphore_wait(doneSem, waitUntil) != 0) {
        [task terminate];
        if (dispatch_semaphore_wait(doneSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC))) != 0) {
            pid_t pid = task.processIdentifier;
            if (pid > 0) {
                kill(pid, SIGKILL);
            }
            dispatch_semaphore_wait(doneSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)));
        }
        dispatch_group_wait(ioGroup, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)));
        return @{
            @"ok": @NO,
            @"canceled": @NO,
            @"message": [NSString stringWithFormat:@"系统授权或管理员脚本超过 %.0f 秒未返回，已取消本次操作。", timeout]
        };
    }

    dispatch_group_wait(ioGroup, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)));

    NSString *stdoutText = stdoutData ? ([[NSString alloc] initWithData:stdoutData encoding:NSUTF8StringEncoding] ?: @"") : @"";
    NSString *stderrText = stderrData ? ([[NSString alloc] initWithData:stderrData encoding:NSUTF8StringEncoding] ?: @"") : @"";
    NSString *rawMessage = stderrText.length > 0 ? stderrText : stdoutText;
    NSString *trimmedMessage = [rawMessage stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if (task.terminationStatus != 0) {
        BOOL canceled = [self isUserCanceledError:trimmedMessage];
        NSString *friendly = canceled
            ? @"已取消管理员授权"
            : (trimmedMessage.length > 0
                ? trimmedMessage
                : [NSString stringWithFormat:@"管理员脚本退出码：%d", task.terminationStatus]);
        return @{@"ok": @NO, @"canceled": @(canceled), @"message": friendly};
    }
    return @{@"ok": @YES, @"canceled": @NO, @"message": stdoutText};
}

@end
