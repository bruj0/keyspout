#import <Security/Security.h>
#import <AppKit/AppKit.h>
#import <WebKit/WebKit.h>
#import "Session.h"
#import "VaultControls.h"
#import <unistd.h>

#ifdef GUEST_TEST
#import "tests/Driver.h"
#endif
#ifdef OPERATOR
#define ROLE @"Operator"
#define PAGE @"protected-operator"
#else
#define ROLE @"Vault"
#define PAGE @"protected-keyspout"
#endif

typedef void (^Reply)(id, NSString *);

@interface Desktop : NSObject <NSApplicationDelegate, WKScriptMessageHandlerWithReply, WKNavigationDelegate, WKUIDelegate>
@end

@implementation Desktop {
    NSWindow *_window;
    WKWebView *_web;
    NSXPCConnection *_connection;
    Session *_local;
    dispatch_queue_t _work;
    BOOL _loaded;
    VaultControls *_controls;
    BOOL _authenticated;
    NSMutableArray<void (^)(void)> *_waiting;
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app { return YES; }
- (BOOL)applicationShouldHandleReopen:(NSApplication *)app hasVisibleWindows:(BOOL)visible {
    [_window deminiaturize:nil];
    [_window makeKeyAndOrderFront:nil];
    return YES;
}
- (void)applicationWillTerminate:(NSNotification *)note {
    [_connection invalidate];
    [_local close];
    _controls = nil;
}
- (void)applicationDidFinishLaunching:(NSNotification *)note {
    _work = dispatch_queue_create("org.keyspout.local", DISPATCH_QUEUE_SERIAL);
    _waiting = [NSMutableArray array];
    NSRect screen = NSScreen.mainScreen.visibleFrame;
    CGFloat width = MIN(1080, screen.size.width-40);
    CGFloat height = MIN(840, screen.size.height-60);
    _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,width,height)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
#ifdef OPERATOR
    _window.title = [@"Keyspout Operator · " stringByAppendingString:NSUserName()];
#else
    _window.title = @"Keyspout Vault · keyspout";
#endif
    _window.releasedWhenClosed = NO;
    _window.restorable = NO;
    _window.contentMinSize = NSMakeSize(400,430);
#ifndef OPERATOR
    _controls = [VaultControls new];

#endif
    NSMenu *bar = [NSMenu new];
    NSMenuItem *appItem = [bar addItemWithTitle:@"" action:NULL keyEquivalent:@""];
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Keyspout"];
    [menu addItemWithTitle:@"Quit Keyspout " ROLE action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = menu;
    NSMenuItem *editItem = [bar addItemWithTitle:@"Edit" action:NULL keyEquivalent:@""];
    NSMenu *edit = [[NSMenu alloc] initWithTitle:@"Edit"];
    [edit addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
    [edit addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [edit addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [edit addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [edit addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = edit;
    NSApp.mainMenu = bar;
    [_window center];
    NSRect initial = _window.frame;
    CGFloat distance = MIN(70, (screen.size.width-initial.size.width)/2);
#ifdef OPERATOR
    initial.origin.x -= distance;
#else
    initial.origin.x += distance;
#endif
    [_window setFrame:initial display:NO];
    [_window setFrameAutosaveName:ROLE];
    WKWebViewConfiguration *config = [WKWebViewConfiguration new];
    config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
    [config.userContentController addScriptMessageHandlerWithReply:self
        contentWorld:WKContentWorld.pageWorld name:@"keyspout"];
    NSURL *resources = NSBundle.mainBundle.resourceURL;
    NSString *script = [NSString stringWithContentsOfURL:[resources URLByAppendingPathComponent:@"assets/app.js"]
        encoding:NSUTF8StringEncoding error:NULL];
    if (!script) exit(14);
    [config.userContentController addUserScript:[[WKUserScript alloc] initWithSource:script
        injectionTime:WKUserScriptInjectionTimeAtDocumentEnd forMainFrameOnly:YES]];
#ifdef GUEST_TEST
    addChecks(config);
#endif
    _web = [[WKWebView alloc] initWithFrame:_window.contentView.bounds configuration:config];
    _web.navigationDelegate = self;
    _web.UIDelegate = self;
    _window.contentView = _web;
    [_window makeKeyAndOrderFront:nil];
    [NSApp activate];
    [_web loadFileURL:[resources URLByAppendingPathComponent:@"index.html"] allowingReadAccessToURL:resources];
    [NSWorkspace.sharedWorkspace.notificationCenter addObserver:self selector:@selector(quit:)
        name:NSWorkspaceSessionDidResignActiveNotification object:nil];
    [NSWorkspace.sharedWorkspace.notificationCenter addObserver:self selector:@selector(quit:)
        name:NSWorkspaceWillSleepNotification object:nil];
    [NSDistributedNotificationCenter.defaultCenter addObserver:self selector:@selector(quit:)
        name:@"com.apple.screenIsLocked" object:nil];
}
- (void)quit:(NSNotification *)notification {
    [NSApp terminate:nil];
}
- (void)webView:(WKWebView *)web decidePolicyForNavigationAction:(WKNavigationAction *)action
    decisionHandler:(void (^)(WKNavigationActionPolicy))decision {
    NSURL *entry = [NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"index.html"];
    BOOL valid = !_loaded && action.targetFrame.mainFrame && [action.request.URL.absoluteString isEqual:entry.absoluteString];
    _loaded |= valid;
    decision(valid ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}
- (void)webView:(WKWebView *)web runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
    initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(NSArray<NSURL *> *))completion {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    [panel beginSheetModalForWindow:_window completionHandler:^(NSModalResponse result) {
        completion(result == NSModalResponseOK ? panel.URLs : nil);
    }];
}

#ifndef OPERATOR
// Start a fresh locked session after interruption. Never transparently resend a write.
- (void)disconnect:(NSXPCConnection *)connection {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (connection != self->_connection) return;
        self->_authenticated = NO;
        self->_connection = nil;
        NSArray *pending = self->_waiting.copy;
        [self->_waiting removeAllObjects];
        if (self->_web && self->_window.visible) {
            // Invalidate any role data still rendered after losing the owner session.
            [self->_web evaluateJavaScript:@"window.dispatchEvent(new Event('keyspout-disconnected'))" completionHandler:nil];
        }
        for (void (^block)(void) in pending) block();
    });
}

- (void)send:(NSData *)frame reply:(Reply)finish {
    if (!_connection) {
        NSXPCConnection *c = [[NSXPCConnection alloc] initWithMachServiceName:SERVICE
            options:NSXPCConnectionPrivileged];
        _connection = c;
        c.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(VaultSession)];
        [c setCodeSigningRequirement:requirement(@"helper")];
        __weak NSXPCConnection *weak = c;
        c.interruptionHandler = ^{ [weak invalidate]; };
        c.invalidationHandler = ^{ [self disconnect:weak]; };
        [c resume];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_SEC),dispatch_get_main_queue(),^{
            if (self->_connection == c && !self->_authenticated) [c invalidate];
        });
        id<VaultSession> remote = [c remoteObjectProxyWithErrorHandler:^(NSError *err) { [c invalidate]; }];
        [remote hello:^{
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self->_connection != c) return;
                if (c.effectiveUserIdentifier != boundUID(@"owner.uid")) { [c invalidate]; return; }
                self->_authenticated = YES;
                NSArray *pending = self->_waiting.copy;
                [self->_waiting removeAllObjects];
                for (void (^block)(void) in pending) block();
            });
        }];
    }
    NSXPCConnection *c = _connection;
    void (^submit)(void) = ^{
        if (!self->_authenticated || self->_connection != c) {
            finish(nil, @"Vault service unavailable. Check the installation and reopen Vault.");
            return;
        }
        id<VaultSession> remote = [c remoteObjectProxyWithErrorHandler:^(NSError *error) {
            [c invalidate];
            finish(nil, @"Vault disconnected. Check the current state before retrying.");
        }];
        [remote request:frame reply:^(NSData *response) { finish(response,nil); }];
    };
    if (_authenticated) submit();
    else [_waiting addObject:submit];
}
#else
- (void)send:(NSData *)frame reply:(Reply)finish {
    dispatch_async(_work, ^{
        if (!self->_local) self->_local = [[Session alloc] initWithRole:PAGE];
        NSData *data = [self->_local sendFrame:frame];
        finish(data, data ? nil : @"Check the Protected Operator account and restart Operator.");
    });
}
#endif

- (void)userContentController:(WKUserContentController *)controller
      didReceiveScriptMessage:(WKScriptMessage *)message replyHandler:(Reply)reply {
    if (!message.frameInfo.mainFrame || message.webView != _web ||
        ![message.body isKindOfClass:NSDictionary.class] || ![message.body[@"body"] isKindOfClass:NSDictionary.class]) {
        reply(nil,@"Invalid desktop request");
        return;
    }
    NSDictionary *request = message.body;
    if (![request[@"path"] isKindOfClass:NSString.class] || ![NSJSONSerialization isValidJSONObject:request]) {
        reply(nil,@"Invalid operation");
        return;
    }
#ifdef OPERATOR
    // Persist only the command preference. Token paths and command results
    // belong to the lifetime of the current nonpersistent web view.
    if ([request[@"path"] isEqual:@"/desktop/command"]) {
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        NSString *key = @"defaultCommand";
        NSString *value = request[@"body"][@"value"];
        if (value) {
            if (![value isKindOfClass:NSString.class] || value.length > 4096) {
                reply(nil,@"Invalid default command");
                return;
            }
            if (value.length) [defaults setObject:value forKey:key];
            else [defaults removeObjectForKey:key];
        }
        reply(@{@"value":[defaults stringForKey:key] ?: @""},nil);
        return;
    }
#endif
    if (NSApp.modalWindow || _window.attachedSheet) {
        if ([request[@"path"] isEqual:@"/api/lock"]) {
            [NSApp abortModal];
            [_connection invalidate];
            [NSApp terminate:nil];
        }
        reply(nil,@"Finish the open dialog first.");
        return;
    }
    NSArray *args = request[@"body"][@"args"];
    if (![args isKindOfClass:NSArray.class]) args = @[];
    if (args.count==2 && [args[0] isEqual:@"pick-recovery"]) {
        if (!_controls || ![@[@"folder",@"archive",@"backup"] containsObject:args[1]]) {
            reply(nil,@"Picker unavailable");
            return;
        }
        reply([_controls pick:args[1]],nil);
        return;
    }
#ifdef GUEST_TEST
    if (_controls && [request[@"path"] isEqual:@"/api/unlock"] && [request[@"body"][@"password"] isEqual:@""]) {
        NSString *fixture = [NSString stringWithContentsOfFile:[NSBundle.mainBundle pathForResource:@"fixture" ofType:@"txt"]
            encoding:NSASCIIStringEncoding error:NULL];
        if (!fixture.length) { reply(nil,@"Missing fixture"); return; }
        request = @{@"path":@"/api/unlock",@"body":@{@"password":fixture}};
    }
#else
    if (_controls) {
        if (!_window.keyWindow && ([request[@"path"] isEqual:@"/api/unlock"] ||
            [request[@"path"] isEqual:@"/api/cache"] || request[@"body"][@"password"])) {
            reply(nil,@"Bring Vault to the front to continue.");
            return;
        }
        request = [_controls prepare:request];
        if (!request) { reply(nil,@"Action canceled."); return; }
    }
#endif
    NSData *frame = [NSJSONSerialization dataWithJSONObject:request options:0 error:NULL];
    if (!frame || frame.length > 256*1024) { reply(nil,@"Request exceeds 256 KiB"); return; }
    [self send:frame reply:^(NSData *data,NSString *failure) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSDictionary *result = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
            if (![result isKindOfClass:NSDictionary.class]) {
                reply(nil, failure ?: @"Invalid desktop reply");
                return;
            }
#ifndef GUEST_TEST
            if (self->_controls) {
                result = [self->_controls finish:result request:message.body];
            }
#endif
            reply(result,nil);
        });
    }];
}
@end

// Ad hoc signing pins the requesting code. Pin its resource location too.
static BOOL trustedBundle(void) {
    NSString *expected = @"/Applications/Keyspout " ROLE @".app";
    NSString *bundle = NSBundle.mainBundle.bundlePath;
    NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:bundle error:NULL];
    if (![attrs[NSFileOwnerAccountID] isEqual:@0] || [NSFileManager.defaultManager isWritableFileAtPath:bundle]) return NO;
    if (![bundle isEqual:expected] || ![bundle.stringByResolvingSymlinksInPath isEqual:expected]) return NO;
    SecStaticCodeRef code = NULL;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)NSBundle.mainBundle.bundleURL,
        kSecCSDefaultFlags,&code) != errSecSuccess) return NO;
    SecRequirementRef expectedCode = NULL;
#ifdef OPERATOR
    NSString *pin = requirement(@"operator");
#else
    NSString *pin = requirement(@"client");
#endif
    OSStatus status = SecRequirementCreateWithString((__bridge CFStringRef)pin,kSecCSDefaultFlags,&expectedCode);
    if (status==errSecSuccess) status = SecStaticCodeCheckValidity(code,kSecCSStrictValidate,expectedCode);
    if (expectedCode) CFRelease(expectedCode);
    CFRelease(code);
    return status == errSecSuccess;
}

int main(void) {
    @autoreleasepool {
        if (geteuid()!=boundUID(@"operator.uid") || getuid()!=geteuid()) return 13;
        if (!trustedBundle()) return 14;
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        Desktop *delegate = [Desktop new];
        NSApp.delegate = delegate;
        [NSApp run];
        (void)delegate.description;
    }
    return 0;
}
