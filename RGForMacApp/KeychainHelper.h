#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

@interface KeychainHelper : NSObject
+ (nullable NSString *)loadValueForService:(NSString *)service account:(NSString *)account;
+ (OSStatus)saveValue:(NSString *)value service:(NSString *)service account:(NSString *)account;
+ (OSStatus)saveUsername:(NSString *)username
                password:(NSString *)password
                 service:(NSString *)service
         usernameAccount:(NSString *)usernameAccount
         passwordAccount:(NSString *)passwordAccount;
@end

NS_ASSUME_NONNULL_END
