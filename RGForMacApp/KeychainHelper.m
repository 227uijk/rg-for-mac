#import "KeychainHelper.h"

@implementation KeychainHelper

+ (NSString *)loadValueForService:(NSString *)service account:(NSString *)account {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef item = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &item);
    if (status != errSecSuccess || !item) {
        return nil;
    }
    NSData *data = CFBridgingRelease(item);
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

+ (OSStatus)saveValue:(NSString *)value service:(NSString *)service account:(NSString *)account {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account
    };
    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *update = @{(__bridge id)kSecValueData: data};
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)update);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *attrs = [query mutableCopy];
        attrs[(__bridge id)kSecValueData] = data;
        status = SecItemAdd((__bridge CFDictionaryRef)attrs, NULL);
    }
    return status;
}

+ (OSStatus)saveUsername:(NSString *)username
                password:(NSString *)password
                 service:(NSString *)service
         usernameAccount:(NSString *)usernameAccount
         passwordAccount:(NSString *)passwordAccount {
    OSStatus status = [self saveValue:username service:service account:usernameAccount];
    if (status != errSecSuccess) {
        return status;
    }
    return [self saveValue:password service:service account:passwordAccount];
}

@end
