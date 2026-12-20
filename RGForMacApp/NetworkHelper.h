#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface NetworkInterfaceInfo : NSObject
@property(nonatomic, copy) NSString *bsdName;
@property(nonatomic, copy) NSString *displayName;
@property(nonatomic, copy) NSString *type;
@property(nonatomic, assign) BOOL isActive;
@property(nonatomic, copy, nullable) NSString *ipv4Address;
@end

@interface NetworkHelper : NSObject
+ (BOOL)isVirtualOrIgnoredInterface:(nullable NSString *)bsdName;
+ (BOOL)dynamicStoreKeysContainPhysicalChange:(nullable NSArray<NSString *> *)changedKeys;
+ (BOOL)isInterfaceActive:(nullable NSString *)bsdName;
+ (nullable NSString *)getIPv4AddressForInterface:(nullable NSString *)ifname;
+ (NSArray<NetworkInterfaceInfo *> *)allEthernetInterfaces;
+ (nullable NetworkInterfaceInfo *)bestEthernetInterfaceFromList:(NSArray<NetworkInterfaceInfo *> *)all
                                                       preferred:(nullable NSString *)preferred;
+ (nullable NetworkInterfaceInfo *)bestEthernetInterfaceWithPreferred:(nullable NSString *)preferred;
+ (BOOL)isLinkLocalIPv4:(nullable NSString *)ip;
+ (nullable NSString *)routerForInterface:(nullable NSString *)ifname;
+ (nullable NSString *)primaryPhysicalInterfaceName;
+ (BOOL)isValidDNSOverTCPReply:(NSData *)data expectedTxID:(uint16_t)txID;
+ (BOOL)probeReachabilityOnInterface:(nullable NSString *)ifname;
@end

NS_ASSUME_NONNULL_END
