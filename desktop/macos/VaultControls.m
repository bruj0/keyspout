#import "VaultControls.h"

static NSString *secureEntry(NSString *title, NSString *detail) {
    if (!NSApp.active) return nil;
    NSAlert *prompt = [NSAlert new];
    prompt.messageText = title;
    prompt.informativeText = detail;
    NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,350,28)];
    prompt.accessoryView = field;
    prompt.window.initialFirstResponder = field;
    [prompt addButtonWithTitle:@"Continue"];
    [prompt addButtonWithTitle:@"Cancel"];
    NSModalResponse response = [prompt runModal];
    NSString *value = field.stringValue;
    field.stringValue = @"";
    return response == NSAlertFirstButtonReturn && value.length ? value : nil;
}

static BOOL confirm(NSString *title, NSString *detail) {
    NSAlert *alert = [NSAlert new];
    alert.messageText = title;
    alert.informativeText = detail;
    [alert addButtonWithTitle:@"Cancel"];
    [alert addButtonWithTitle:@"Confirm"];
    return [alert runModal] == NSAlertSecondButtonReturn;
}

static NSString *actionSummary(NSArray<NSString *> *args) {
    NSData *encoded = [NSJSONSerialization dataWithJSONObject:args options:0 error:NULL];
    NSString *details = [[NSString alloc] initWithData:encoded encoding:NSUTF8StringEncoding];
    if ([args.firstObject isEqual:@"backup"]) return [NSString stringWithFormat:@"Create a verified encrypted backup at %@",args.lastObject];
    if ([args.firstObject isEqual:@"restore"] && args.count==4)
        return [NSString stringWithFormat:@"Restore %@ into the new folder %@",args[1],args[3]];
    if ([args.firstObject isEqual:@"import"] && [args.lastObject isEqual:@"--stdin"])
        return @"Import the reviewed names and values from the current preview. Changed values create new versions.";
    if ([args.firstObject isEqual:@"setup"]) return @"Reset the Protected vault and remove its binding. The CLI writes a backup first.\nAdministrative setup is required to use the apps again.";
    if ([args.firstObject isEqual:@"agent"] && args.count==5)
        return [NSString stringWithFormat:@"Approve agent %@ with the reviewed key digest\n%@",args[2],args[4]];
    if ([args.firstObject isEqual:@"share"] && args.count==3)
        return [NSString stringWithFormat:@"%@ request %@",[args[1] capitalizedString],args[2]];
    if ([args.firstObject isEqual:@"secret"] && args.count==3)
        return [NSString stringWithFormat:@"%@ secret %@",[args[1] capitalizedString],args[2]];
    return details;
}

@implementation VaultControls {
    NSString *_preview;
    NSDictionary *_review;
    NSDate *_previewExpiry;
}
- (NSDictionary *)pick:(NSString *)kind {
    // All recovery paths are interpreted by the owner child.
    NSSavePanel *panel;
    if ([kind isEqual:@"backup"]) {
        panel = [NSSavePanel savePanel];
        panel.nameFieldStringValue = @"Keyspout.kspbak";
    } else {
        NSOpenPanel *open = [NSOpenPanel openPanel];
        open.canChooseDirectories = [kind isEqual:@"folder"];
        open.canChooseFiles = [kind isEqual:@"archive"];
        panel = open;
    }
    NSURL *directory = [NSURL fileURLWithPath:@"/Users/Shared/Keyspout Recovery" isDirectory:YES];
    panel.directoryURL = directory;
    panel.message = @"Choose Keyspout Recovery. To use a private path under /Users/keyspout, type it in Vault.";
    if ([panel runModal] != NSModalResponseOK) return @{@"ok":@NO,@"stderr":@"Selection canceled."};
    NSString *chosen = panel.URL.path;
    if (![chosen isEqual:directory.path] && ![chosen hasPrefix:[directory.path stringByAppendingString:@"/"]]) {
        return @{@"ok":@NO,@"stderr":@"Use Keyspout Recovery or type the owner path manually."};
    }
    return @{@"ok":@YES,@"exit":@0,@"document":@{@"path":chosen}};
}

- (NSDictionary *)prepare:(NSDictionary *)request {
    NSString *path = request[@"path"];
    if (_previewExpiry && _previewExpiry.timeIntervalSinceNow <= 0) _preview = nil;
    if ([path isEqual:@"/api/lock"] || [path isEqual:@"/api/unlock"]) _review = nil;
    NSMutableDictionary *body = [request[@"body"] mutableCopy];
    [body removeObjectForKey:@"password"];
    [body removeObjectForKey:@"bw_session"];
    // A reply from the web renderer cannot fill either native-only channel.

    id source = body[@"stdin"];
    [body removeObjectForKey:@"stdin"];
    if ([path isEqual:@"/api/lock"] || [path isEqual:@"/api/unlock"]) _preview = nil;
    if ([path isEqual:@"/api/cache"] && !confirm(@"Change the vault password cache?",
        [NSString stringWithFormat:@"Keep the password in the owner process for %@ minutes. Zero disables caching.",body[@"minutes"]])) return nil;
    if ([path isEqual:@"/api/unlock"]) {
        NSString *password = secureEntry(@"Unlock Keyspout Vault", @"Enter your vault password.");
        if (!password) return nil;
        body[@"password"] = password;
    } else if ([path isEqual:@"/api/invoke"]) {
        NSArray *args = body[@"args"];
        if (![args isKindOfClass:NSArray.class] || !args.count) return nil;
        for (id part in args) if (![part isKindOfClass:NSString.class]) return nil;
        NSString *verb = args.firstObject;
        NSString *sub = args.count>1 ? args[1] : @"";
        if ([verb isEqual:@"import"] && [args.lastObject isEqual:@"--stdin"] && [sub isEqual:@"--preview"]) _preview = nil;
        if ([verb isEqual:@"import"] && [sub isEqual:@"--reviewed"]) body[@"stdin"] = request[@"body"][@"stdin"] ?: @"";
        if ([verb isEqual:@"secret"] && [sub isEqual:@"set"]) {
            NSString *value = secureEntry(@"Enter the new secret value", args.lastObject);
            if (!value) return nil;
            body[@"stdin"] = value;
        }
        if ([verb isEqual:@"import"] && [args.lastObject isEqual:@"--stdin"]) {
            if ([sub isEqual:@"--preview"]) {
                _preview = nil;
                if ([source isEqual:@"choose"]) {
                    NSOpenPanel *panel = [NSOpenPanel openPanel];
                    if ([panel runModal]!=NSModalResponseOK) return nil;
                    NSFileHandle *file = [NSFileHandle fileHandleForReadingFromURL:panel.URL error:NULL];
                    NSData *bytes = [file readDataUpToLength:256*1024+1 error:NULL];
                    [file closeFile];
                    if (!bytes || bytes.length > 256*1024) return nil;
                    _preview = [[NSString alloc] initWithData:bytes encoding:NSUTF8StringEncoding];
                } else if ([source isEqual:@"paste"]) {
                    if (!confirm(@"Read .env from the clipboard?", @"Only the names appear in the preview.")) return nil;
                    _preview = [NSPasteboard.generalPasteboard stringForType:NSPasteboardTypeString];
                }
            }
            if (!_preview.length) return nil;
            if ([sub isEqual:@"--preview"]) _previewExpiry = [NSDate dateWithTimeIntervalSinceNow:120];
            body[@"stdin"] = _preview;
            if ([sub isEqual:@"--stdin"]) _preview = nil;
        }
        BOOL readOnly = [verb isEqual:@"status"] ||
            ([verb isEqual:@"agent"] && [@[@"list",@"pending"] containsObject:sub]) ||
            ([verb isEqual:@"share"] && [@[@"requests",@"review"] containsObject:sub]) ||
            ([verb isEqual:@"secret"] && [sub isEqual:@"list"]) ||
            ([verb isEqual:@"team"] && [@[@"list",@"members"] containsObject:sub]) ||
            ([verb isEqual:@"import"] && [sub isEqual:@"--preview"]);
        if (!readOnly && !NSApp.active) return nil;
        NSString *summary = actionSummary(args);
        if ([verb isEqual:@"share"] && ( [sub isEqual:@"approve"] || [sub isEqual:@"deny"] )) {
            if (![_review[@"request_id"] isEqual:args.lastObject]) return nil;
            NSDate *expires = [NSDate dateWithTimeIntervalSince1970:[_review[@"review_expires_at"] doubleValue]];
            if (expires.timeIntervalSinceNow <= 0) { _review=nil; return nil; }
            summary = [NSString stringWithFormat:@"%@ %@ for %@\nVersion %@ · %@ uses\nRecipient %@\nReview %@",
                [sub capitalizedString],_review[@"secret_name"],_review[@"agent"],_review[@"record_version"],
                _review[@"uses"],_review[@"recipient_fingerprint"],_review[@"review_digest"]];
        }
        if (!readOnly || request[@"body"][@"password"]) {
            if (!NSApp.active) return nil;
            NSString *password = secureEntry(@"Authorize with your vault password",summary);
            if (!password) return nil;
            body[@"password"] = password;
        }
        if ([args isEqual:@[@"import",@"--from",@"bitwarden"]]) {
            NSString *session = secureEntry(@"Bitwarden session", @"Enter the session from the trusted owner CLI.");
            if (!session) return nil;
            body[@"bw_session"] = session;
        }
    }
    return @{@"path":path,@"body":body};
}

- (NSDictionary *)finish:(NSDictionary *)result request:(NSDictionary *)request {
    if ([request[@"path"] isEqual:@"/api/session"] && [result[@"locked"] boolValue] && [result[@"cache"][@"enabled"] boolValue]) {
        _preview = nil;
        _review = nil;
    }
    NSArray *args = request[@"body"][@"args"];
    if ([args isKindOfClass:NSArray.class] && args.count==3 && [args[0] isEqual:@"share"]) {
        _review = [args[1] isEqual:@"review"] && [result[@"ok"] boolValue] &&
            [result[@"document"] isKindOfClass:NSDictionary.class] ? result[@"document"] : nil;
    }
    if ([args isKindOfClass:NSArray.class] && args.count==3 &&
        [args[0] isEqual:@"secret"] && [args[1] isEqual:@"get"]) {
        if (![result[@"ok"] boolValue]) return result;

        if (!NSApp.active || ![result[@"document"] isKindOfClass:NSDictionary.class]) return @{@"error":@"Bring Vault to the front and reveal again."};
        NSString *value = result[@"document"][@"value"];
        if (![value isKindOfClass:NSString.class]) return @{@"error":@"Secret unavailable"};
        NSAlert *alert = [NSAlert new];
        alert.messageText = args.lastObject;
        alert.informativeText = value;
        [alert addButtonWithTitle:@"Hide"];
        __weak NSWindow *window = alert.window;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC),dispatch_get_main_queue(),^{
            if (window && NSApp.modalWindow==window) [NSApp abortModal];
        });
        [alert runModal];
        alert.informativeText = @"";
        return @{@"ok":@YES,@"exit":@0,@"document":@{@"shown":@YES}};
    }
    return result;
}
@end
