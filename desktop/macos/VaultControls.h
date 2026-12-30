#import <AppKit/AppKit.h>

// Native controls keep password input, secret entry and reveal out of the web page.
@interface VaultControls : NSObject
- (NSDictionary *)prepare:(NSDictionary *)request;
- (NSDictionary *)finish:(NSDictionary *)result request:(NSDictionary *)request;
- (NSDictionary *)pick:(NSString *)kind;
@end
