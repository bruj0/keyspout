// Generate local icon assets for the two independently signed bundles.
#import <AppKit/AppKit.h>

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 3) return 1;
        BOOL vault = !strcmp(argv[1],"Vault");
        NSString *directory = @(argv[2]);
        for (int base=16; base<=512; base*=2) {
            if (base==64) continue;
            for (int scale=1; scale<=2; scale++) {
                int size = base*scale;
                NSBitmapImageRep *bitmap = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
                    pixelsWide:size pixelsHigh:size bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES
                    isPlanar:NO colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
                [NSGraphicsContext saveGraphicsState];
                NSGraphicsContext.currentContext = [NSGraphicsContext graphicsContextWithBitmapImageRep:bitmap];
                NSAffineTransform *transform = [NSAffineTransform transform];
                [transform scaleBy:size/100.0];
                [transform concat];
                NSColor *lime = [NSColor colorWithSRGBRed:0.72 green:0.95 blue:0.20 alpha:1];
                NSColor *navy = [NSColor colorWithSRGBRed:0.055 green:0.095 blue:0.17 alpha:1];
                [(vault ? lime : navy) setFill];
                [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(5,5,90,90) xRadius:21 yRadius:21] fill];
                NSImage *glyph = [NSImage imageWithSystemSymbolName:vault?@"lock.fill":@"paperplane.fill"
                    accessibilityDescription:nil];
                if (!glyph) return 2;
                NSSize sz = glyph.size;
                CGFloat ratio = 53/MAX(sz.width,sz.height);
                NSRect rect = NSMakeRect(50-sz.width*ratio/2,50-sz.height*ratio/2,sz.width*ratio,sz.height*ratio);
                CGContextBeginTransparencyLayerWithRect(NSGraphicsContext.currentContext.CGContext,rect,NULL);
                [glyph drawInRect:rect];
                [(vault ? navy : lime) setFill];
                NSRectFillUsingOperation(rect,NSCompositingOperationSourceIn);
                CGContextEndTransparencyLayer(NSGraphicsContext.currentContext.CGContext);
                [NSGraphicsContext restoreGraphicsState];
                NSString *file = [NSString stringWithFormat:@"icon_%dx%d%@.png",base,base,scale==2?@"@2x":@""];
                NSData *png = [bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                if (![png writeToFile:[directory stringByAppendingPathComponent:file] atomically:YES]) return 3;
            }
        }
    }
    return 0;
}
