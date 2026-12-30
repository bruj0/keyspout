#import "Session.h"
#import <SystemConfiguration/SystemConfiguration.h>
#import <unistd.h>

static uid_t operatorUID;
static uid_t ownerUID;

static BOOL active(NSXPCConnection *c) {
    NSDictionary *state = CFBridgingRelease(SCDynamicStoreCopyValue(NULL, CFSTR("State:/Users/ConsoleUser")));
    if (c.effectiveUserIdentifier != operatorUID || ![state[@"UID"] isEqual:@(operatorUID)]) return NO;
    for (NSDictionary *s in state[@"SessionInfo"]) {
        if ([s[@"kCGSSessionOnConsoleKey"] boolValue] && [s[@"kCGSessionLoginDoneKey"] boolValue]
            && [s[@"kCGSSessionUserIDKey"] isEqual:@(operatorUID)]
            && [s[@"kCGSSessionAuditIDKey"] isEqual:@(c.auditSessionIdentifier)]) return YES;
    }
    return NO;
}


// Every accepted connection owns a separate child and password lifetime.
@interface Peer : NSObject <VaultSession>
@end
@implementation Peer {
    Session *_session;
    dispatch_queue_t _queue;
    BOOL _ready;
}
- (instancetype)init {
    if ((self = [super init])) _queue = dispatch_queue_create("org.keyspout.vault", DISPATCH_QUEUE_SERIAL);
    return self;
}
- (void)hello:(void (^)(void))reply {
    NSXPCConnection *connection = NSXPCConnection.currentConnection;
    if (!active(connection) || _ready) { [connection invalidate]; return; }
    _ready = YES;
    reply();
}
- (void)request:(NSData *)frame reply:(void (^)(NSData *))reply {
    NSXPCConnection *connection = NSXPCConnection.currentConnection;
    if (!_ready || !active(connection) || frame.length > 256*1024) {
        [connection invalidate];
        return;
    }
    dispatch_async(_queue, ^{
        if (!active(connection)) { [connection invalidate]; return; }
        if (!self->_session) self->_session = [[Session alloc] initWithRole:@"protected-keyspout"];
        NSData *result = [self->_session sendFrame:frame];
        if (!result || !active(connection)) { [connection invalidate]; return; }
        reply(result);
    });
}
- (void)stop {
    dispatch_async(_queue, ^{
        [self->_session close];
        self->_session = nil;
    });
}
@end

@interface Server : NSObject <NSXPCListenerDelegate>
@property(nonatomic) NSInteger connections;
@end
@implementation Server
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)c {
    if (!active(c)) return NO;
    [c setCodeSigningRequirement:requirement(@"client")];
    Peer *peer = [Peer new];
    c.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(VaultSession)];
    c.exportedObject = peer;
    @synchronized(self) { self.connections++; }
    c.invalidationHandler = ^{
        [peer stop];
        @synchronized(self) { self.connections--; }
    };
    [c resume];
    return YES;
}
@end

int main(void) {
    @autoreleasepool {
        operatorUID = boundUID(@"operator.uid");
        ownerUID = boundUID(@"owner.uid");
        if (getuid()!=ownerUID || geteuid()!=ownerUID || ownerUID==operatorUID ||
            ![NSUserName() isEqual:@"keyspout"] || ![NSHomeDirectory() isEqual:@"/Users/keyspout"]) return 12;
        NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:SERVICE];
        Server *server = [Server new];
        listener.delegate = server;
        [listener setConnectionCodeSigningRequirement:requirement(@"client")];
        [listener resume];
        do {
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:15]];
            @synchronized(server) { if (!server.connections) break; }
        } while (YES);
        [listener invalidate];
    }
    return 0;
}
