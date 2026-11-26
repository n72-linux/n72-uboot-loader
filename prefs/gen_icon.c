/* gen_icon.c — macOS host tool to generate crisp 29x29 Settings icon PNG
 * for N72Boot.bundle (split cobalt/emerald rounded tile with dual-boot glyph).
 *
 *   cc -O2 -Wall -Wextra prefs/gen_icon.c \
 *      -framework CoreGraphics -framework ImageIO -framework CoreFoundation \
 *      -o prefs/gen_icon
 *   ./prefs/gen_icon prefs/N72Boot.png 29
 */
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <stdlib.h>

static void write_png(CGImageRef img, const char *path)
{
    CFStringRef s = CFStringCreateWithCString(NULL, path, kCFStringEncodingUTF8);
    CFURLRef url = CFURLCreateWithFileSystemPath(NULL, s, kCFURLPOSIXPathStyle, false);
    CGImageDestinationRef dst = CGImageDestinationCreateWithURL(
        url, CFSTR("public.png"), 1, NULL);
    if (!dst) {
        fprintf(stderr, "gen_icon: cannot open %s\n", path);
        exit(1);
    }
    CGImageDestinationAddImage(dst, img, NULL);
    if (!CGImageDestinationFinalize(dst)) {
        fprintf(stderr, "gen_icon: write failed for %s\n", path);
        exit(1);
    }
    CFRelease(dst);
    CFRelease(url);
    CFRelease(s);
}

int main(int argc, char **argv)
{
    const char *out = argc > 1 ? argv[1] : "prefs/N72Boot.png";
    int sz = argc > 2 ? atoi(argv[2]) : 29;
    CGFloat s = (CGFloat)sz;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(
        NULL, (size_t)sz, (size_t)sz, 8, (size_t)sz * 4, cs,
        kCGImageAlphaPremultipliedLast);
    CGPathRef clip;
    CGGradientRef grad;
    CGFloat comps[] = {
        0.10, 0.10, 0.16, 1.0,
        0.16, 0.15, 0.25, 1.0,
    };
    CGFloat locs[] = { 0.0, 1.0 };

    /* Top-left origin */
    CGContextTranslateCTM(ctx, 0, s);
    CGContextScaleCTM(ctx, 1, -1);

    /* Rounded iOS Settings tile clip */
    clip = CGPathCreateWithRoundedRect(CGRectMake(0.5, 0.5, s - 1.0, s - 1.0),
                                       s * 0.22, s * 0.22, NULL);
    CGContextSaveGState(ctx);
    CGContextAddPath(ctx, clip);
    CGContextClip(ctx);

    grad = CGGradientCreateWithColorComponents(cs, comps, locs, 2);
    CGContextDrawLinearGradient(ctx, grad, CGPointMake(0, 0), CGPointMake(0, s), 0);
    CGGradientRelease(grad);

    /* Left half pill: cobalt (iOS) */
    {
        CGPathRef p = CGPathCreateWithRoundedRect(
            CGRectMake(s * 0.14, s * 0.20, s * 0.31, s * 0.60),
            s * 0.08, s * 0.08, NULL);
        CGContextSetRGBFillColor(ctx, 0.23, 0.48, 0.95, 1.0);
        CGContextAddPath(ctx, p);
        CGContextFillPath(ctx);
        CGPathRelease(p);
    }
    /* Right half pill: emerald (Alpine) */
    {
        CGPathRef p = CGPathCreateWithRoundedRect(
            CGRectMake(s * 0.55, s * 0.20, s * 0.31, s * 0.60),
            s * 0.08, s * 0.08, NULL);
        CGContextSetRGBFillColor(ctx, 0.13, 0.73, 0.51, 1.0);
        CGContextAddPath(ctx, p);
        CGContextFillPath(ctx);
        CGPathRelease(p);
    }
    CGContextRestoreGState(ctx);

    /* Subtle hairline border */
    CGContextSetRGBStrokeColor(ctx, 1.0, 1.0, 1.0, 0.18);
    CGContextSetLineWidth(ctx, 1.0);
    CGContextAddPath(ctx, clip);
    CGContextStrokePath(ctx);
    CGPathRelease(clip);

    CGImageRef img = CGBitmapContextCreateImage(ctx);
    write_png(img, out);
    CGImageRelease(img);
    CGContextRelease(ctx);
    CGColorSpaceRelease(cs);
    return 0;
}
