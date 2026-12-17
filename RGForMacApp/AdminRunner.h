#import <Foundation/Foundation.h>
#include <sys/stat.h>

NS_ASSUME_NONNULL_BEGIN

@interface AdminRunner : NSObject
+ (BOOL)isSafeInterfaceName:(nullable NSString *)iface;
+ (BOOL)isRegularPath:(NSString *)path;
+ (BOOL)isCurrentUserPath:(NSString *)path mode:(mode_t)expectedMode;
+ (BOOL)ensureCurrentUserPath:(NSString *)path mode:(mode_t)expectedMode;
+ (BOOL)writePassword:(NSString *)password toPath:(NSString *)path;
+ (BOOL)writeControlRequestAtPath:(NSString *)path;
+ (BOOL)waitForFileRemovalAtPath:(NSString *)path timeout:(NSTimeInterval)timeout;
+ (nullable NSString *)lastLoggedProblemInFile:(NSString *)logFilePath;
+ (void)appendAppLogLine:(NSString *)line toLogFile:(NSString *)logFilePath logDir:(NSString *)logDir;
+ (NSString *)shellQuote:(NSString *)value;
+ (NSString *)appleScriptQuote:(NSString *)value;
+ (NSDictionary<NSString *, id> *)runAdminShell:(NSString *)command timeout:(NSTimeInterval)timeout;
@end

NS_ASSUME_NONNULL_END
