#import <Foundation/Foundation.h>

#define SERVICE @"org.keyspout.desktop.vault"
#define ROOT @"/Library/KeyspoutDesktop/"

// The first message must stay empty. The client authenticates the first reply.
@protocol VaultSession
- (void)hello:(void (^)(void))reply;
- (void)request:(NSData *)frame reply:(void (^)(NSData *))reply;
@end

NSString *requirement(NSString *file);
uid_t boundUID(NSString *file);

@interface Session : NSObject
- (instancetype)initWithRole:(NSString *)role;
- (NSData *)sendFrame:(NSData *)frame;
- (void)close;
@end
