#import <Security/Security.h>
#import "Session.h"
#import <unistd.h>

static NSString *setting(NSString *file) {
    return [NSString stringWithContentsOfFile:[ROOT stringByAppendingString:file]
                                    encoding:NSASCIIStringEncoding error:NULL];
}

NSString *requirement(NSString *file) {
    NSString *hash = setting(file);
    if (hash.length != 40 || [hash rangeOfCharacterFromSet:
        [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location != NSNotFound)
        exit(11);
    return [NSString stringWithFormat:@"cdhash H\"%@\"", hash];
}

uid_t boundUID(NSString *file) {
    NSString *uid = setting(file);
    if (uid.intValue <= 0 || ![uid isEqual:@(uid.intValue).stringValue]) exit(12);
    return (uid_t)uid.intValue;
}

@implementation Session {
    NSTask *_child;
    NSFileHandle *_input;
    NSFileHandle *_output;
}
- (instancetype)initWithRole:(NSString *)role {
    if (!(self = [super init])) return nil;
    // Pin the OS binary independently of the two XPC peers.
    NSURL *tool = [NSURL fileURLWithPath:@"/usr/local/bin/ksp"];
    SecStaticCodeRef code = NULL;
    SecRequirementRef expected = NULL;
    OSStatus status = SecStaticCodeCreateWithPath((__bridge CFURLRef)tool,kSecCSDefaultFlags,&code);
    if (status != errSecSuccess) return nil;
    status = SecRequirementCreateWithString((__bridge CFStringRef)requirement(@"cli"),kSecCSDefaultFlags,&expected);
    if (status == errSecSuccess) status = SecStaticCodeCheckValidity(code,kSecCSDefaultFlags,expected);
    if (expected) CFRelease(expected);
    CFRelease(code);
    if (status != errSecSuccess) return nil;
    _child = [NSTask new];
    _child.executableURL = tool;
    _child.arguments = @[@"ui", @"--desktop", role];
    _child.currentDirectoryURL = [NSURL fileURLWithPath:NSHomeDirectory()];
    NSMutableDictionary *env = [@{@"HOME": NSHomeDirectory(), @"USER": NSUserName(),
        @"LOGNAME": NSUserName(), @"PATH": @"/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"} mutableCopy];
    if ([role isEqual:@"protected-operator"]) {
        // Preserve the console user's environment for token execution, while
        // keeping discovery and the launch identity fixed to the OS account.
        NSDictionary *launch = NSProcessInfo.processInfo.environment;
        for (NSString *name in launch) {
            if (![name hasPrefix:@"KSP_"] && ![name hasPrefix:@"DYLD_"] &&
                ![@[@"HOME",@"USER",@"LOGNAME",@"BW_SESSION"] containsObject:name])
                env[name] = launch[name];
        }
    }
    if ([role isEqual:@"protected-keyspout"]) {
        env[@"KSP_DESKTOP_BOUND_OPERATOR"] = @(boundUID(@"operator.uid")).stringValue;
    }
    _child.environment = env;
    NSPipe *input = [NSPipe pipe], *output = [NSPipe pipe];
    _child.standardInput = input;
    _child.standardOutput = output;
    _child.standardError = NSFileHandle.fileHandleWithNullDevice;
    _input = input.fileHandleForWriting;
    _output = output.fileHandleForReading;
    if (![_child launchAndReturnError:NULL]) return nil;
    return self;
}

// One serial queue per child keeps replies paired with requests.
- (NSData *)sendFrame:(NSData *)frame {
    if (!frame.length || frame.length > 256*1024 || !_child.running) return nil;
    @try {
        uint32_t size = htonl((uint32_t)frame.length);
        [_input writeData:[NSData dataWithBytes:&size length:sizeof(size)]];
        [_input writeData:frame];
        NSData *header = [_output readDataOfLength:sizeof(size)];
        if (header.length != sizeof(size)) return nil;
        [header getBytes:&size length:sizeof(size)];
        size = ntohl(size);
        if (!size || size > 32*1024*1024) return nil;
        NSData *response = [_output readDataOfLength:size];
        return response.length == size ? response : nil;
    } @catch (NSException *exception) {
        [self close];
        return nil;
    }
}
- (void)close {
    [_input closeFile];
    if (_child.running) [_child terminate];
}
- (void)dealloc { [self close]; }
@end
