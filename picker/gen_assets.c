/* gen_assets.c — host (macOS) generator for picker/assets.h
 *
 * Rasterizes two 8-bit-alpha bitmap fonts with CoreText/CoreGraphics and two
 * 40x40 alpha-mask icons, then prints a self-contained C header on stdout.
 * No third-party dependencies; no Pillow/PIL.
 *
 *   cc -O2 -Wall -Wextra picker/gen_assets.c \
 *      -framework CoreText -framework CoreGraphics -framework CoreFoundation \
 *      -o picker/gen_assets
 *   ./picker/gen_assets > picker/assets.h
 */
#include <CoreText/CoreText.h>
#include <CoreGraphics/CoreGraphics.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CELL     64          /* rasterization cell (px)                  */
#define ORIGIN_X 8.0         /* pen x inside the cell                    */
#define ORIGIN_Y 20.0        /* baseline y inside the cell (bottom-up CG) */
#define FIRST    0x20
#define LAST     0x7E
#define NGLYPH   (LAST - FIRST + 1)

struct glyph {
    unsigned off;
    unsigned w, h;
    int xoff, yoff;
    unsigned adv;
};

struct fontout {
    const char *name;
    struct glyph g[NGLYPH];
    unsigned char *data;
    unsigned datalen;
    unsigned ascent, line_height;
};

static void die(const char *msg)
{
    fprintf(stderr, "gen_assets: %s\n", msg);
    exit(1);
}

/* ---- core-text helpers ---- */

static CTFontRef make_font(const char *psname, double size)
{
    CFStringRef name = CFStringCreateWithCString(NULL, psname,
                                                 kCFStringEncodingUTF8);
    CTFontRef f = NULL;
    if (name) {
        f = CTFontCreateWithName(name, size, NULL);
        CFRelease(name);
    }
    if (!f)
        f = CTFontCreateUIFontForLanguage(kCTFontUIFontSystem, size, NULL);
    if (!f)
        die("cannot create font");
    return f;
}

/* renders one UTF-16 code unit, returns the advance in px */
static double draw_cell(CGContextRef ctx, CTFontRef font, unsigned short ch)
{
    UniChar u = (UniChar)ch;
    CFStringRef s = CFStringCreateWithCharacters(NULL, &u, 1);
    CFMutableDictionaryRef attrs;
    CFAttributedStringRef as;
    CTLineRef line;
    double width;

    if (!s)
        die("CFStringCreateWithCharacters");
    attrs = CFDictionaryCreateMutable(NULL, 1,
                                      &kCFTypeDictionaryKeyCallBacks,
                                      &kCFTypeDictionaryValueCallBacks);
    CFDictionaryAddValue(attrs, kCTFontAttributeName, font);
    as = CFAttributedStringCreate(NULL, s, attrs);
    line = CTLineCreateWithAttributedString(as);

    CGContextSetTextMatrix(ctx, CGAffineTransformIdentity);
    CGContextSetTextPosition(ctx, ORIGIN_X, ORIGIN_Y);
    CTLineDraw(line, ctx);
    width = CTLineGetTypographicBounds(line, NULL, NULL, NULL);

    CFRelease(line);
    CFRelease(as);
    CFRelease(attrs);
    CFRelease(s);
    return width;
}

/* fills the flat alpha array for one font; returns 0 on success */
static int build_font(struct fontout *fo, const char *psname, double size)
{
    unsigned char *cell;
    unsigned cap = 512, n = 0;
    unsigned char *data;
    int c;
    CTFontRef font = make_font(psname, size);
    CGContextRef ctx;
    CGFloat asc = 0, desc = 0, lead = 0;

    /* baseline metrics from a representative line, using this font */
    {
        UniChar u[2] = { 'H', 'g' };
        CFStringRef s = CFStringCreateWithCharacters(NULL, u, 2);
        CFMutableDictionaryRef at = CFDictionaryCreateMutable(
            NULL, 1, &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks);
        CFAttributedStringRef as;
        CTLineRef line;
        CFDictionaryAddValue(at, kCTFontAttributeName, font);
        as = CFAttributedStringCreate(NULL, s, at);
        line = CTLineCreateWithAttributedString(as);
        CTLineGetTypographicBounds(line, &asc, &desc, &lead);
        CFRelease(line);
        CFRelease(as);
        CFRelease(at);
        CFRelease(s);
    }
    fo->ascent = (unsigned)(asc + 0.5);
    fo->line_height = (unsigned)(asc + desc + lead + 0.5);

    cell = calloc(CELL * CELL, 1);
    data = malloc(cap);
    if (!cell || !data)
        die("out of memory");

    /* Alpha-only: this host's CoreGraphics drops ink into a kCGImageAlphaNone
     * gray context, and an alpha mask is exactly what the picker blits. */
    ctx = CGBitmapContextCreate(cell, CELL, CELL, 8, CELL, NULL,
                                kCGImageAlphaOnly);
    if (!ctx)
        die("CGBitmapContextCreate (font cell)");
    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);
    CGContextSetShouldSmoothFonts(ctx, false);   /* pure grayscale alpha */
    CGContextSetGrayFillColor(ctx, 1.0, 1.0);    /* opaque white ink */

    for (c = FIRST; c <= LAST; ++c) {
        struct glyph *g = &fo->g[c - FIRST];
        unsigned x, y, x0 = CELL, y0 = CELL, x1 = 0, y1 = 0, found = 0;
        double adv;

        memset(cell, 0, CELL * CELL);
        adv = draw_cell(ctx, font, (unsigned short)c);

        for (y = 0; y < CELL; ++y)
            for (x = 0; x < CELL; ++x)
                if (cell[y * CELL + x]) {
                    if (x < x0) x0 = x;
                    if (x > x1) x1 = x;
                    if (y < y0) y0 = y;
                    if (y > y1) y1 = y;
                    found = 1;
                }

        g->adv = (unsigned)(adv + 0.5);
        if (g->adv < 1) g->adv = 1;
        if (!found) {                 /* e.g. space */
            g->w = g->h = 0;
            g->xoff = g->yoff = 0;
            g->off = 0;
            continue;
        }
        g->w = x1 - x0 + 1;
        g->h = y1 - y0 + 1;
        g->xoff = (int)x0 - (int)ORIGIN_X;
        /* memory row y0 is the top-most inked row; user y = CELL-1-y */
        g->yoff = (int)(CELL - 1 - y0) - (int)ORIGIN_Y;

        if (n + g->w * g->h > cap) {
            while (n + g->w * g->h > cap)
                cap *= 2;
            data = realloc(data, cap);
            if (!data)
                die("out of memory (font data)");
        }
        g->off = n;
        for (y = y0; y <= y1; ++y) {
            memcpy(data + n, cell + y * CELL + x0, g->w);
            n += g->w;
        }
    }

    CGContextRelease(ctx);
    CFRelease(font);
    free(cell);
    fo->data = data;
    fo->datalen = n;
    return 0;
}

/* ---- icons ---- */

static unsigned char *raster_icon(void (*draw)(CGContextRef))
{
    unsigned char *buf = calloc(40 * 40, 1);
    CGContextRef ctx;
    if (!buf)
        die("out of memory (icon)");
    /* alpha-only mask: what draw_alpha_mask() blits */
    ctx = CGBitmapContextCreate(buf, 40, 40, 8, 40, NULL,
                                kCGImageAlphaOnly);
    if (!ctx)
        die("CGBitmapContextCreate (icon)");
    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGContextSetLineCap(ctx, kCGLineCapRound);
    /* top-left origin coordinates: flip the y axis once */
    CGContextTranslateCTM(ctx, 0, 40);
    CGContextScaleCTM(ctx, 1, -1);
    draw(ctx);
    CGContextRelease(ctx);
    return buf;
}

static void draw_ios(CGContextRef ctx)
{
    CGPathRef p;

    /* iPod body: rounded rect stroked 2 px */
    CGContextSetGrayStrokeColor(ctx, 1.0, 1.0);
    CGContextSetLineWidth(ctx, 2.0);
    p = CGPathCreateWithRoundedRect(CGRectMake(11, 5, 18, 30), 3.5, 3.5, NULL);
    CGContextAddPath(ctx, p);
    CGContextStrokePath(ctx);
    CGPathRelease(p);

    /* screen inset, 35% alpha */
    CGContextSetGrayFillColor(ctx, 1.0, 0.35);
    p = CGPathCreateWithRoundedRect(CGRectMake(14, 9, 12, 15), 1.0, 1.0, NULL);
    CGContextAddPath(ctx, p);
    CGContextFillPath(ctx);
    CGPathRelease(p);

    /* home button */
    CGContextSetGrayFillColor(ctx, 1.0, 1.0);
    CGContextFillEllipseInRect(ctx, CGRectMake(18, 28, 4, 4));
}

static void draw_alpine(CGContextRef ctx)
{
    CGMutablePathRef p = CGPathCreateMutable();
    CGContextSetGrayFillColor(ctx, 1.0, 1.0);

    CGPathMoveToPoint(p, NULL, 7, 29);
    CGPathAddLineToPoint(p, NULL, 16, 11);
    CGPathAddLineToPoint(p, NULL, 25, 29);
    CGPathCloseSubpath(p);

    CGPathMoveToPoint(p, NULL, 19, 29);
    CGPathAddLineToPoint(p, NULL, 26, 16);
    CGPathAddLineToPoint(p, NULL, 33, 29);
    CGPathCloseSubpath(p);

    CGContextAddPath(ctx, p);
    CGContextFillPath(ctx);
    CGPathRelease(p);

    /* snow-cap notch at the taller peak: clear (subtract) from the mask */
    CGContextSetBlendMode(ctx, kCGBlendModeClear);
    {
        CGMutablePathRef n = CGPathCreateMutable();
        CGPathMoveToPoint(n, NULL, 16, 11);
        CGPathAddLineToPoint(n, NULL, 14, 16);
        CGPathAddLineToPoint(n, NULL, 18, 16);
        CGPathCloseSubpath(n);
        CGContextAddPath(ctx, n);
        CGContextFillPath(ctx);
        CGPathRelease(n);
    }
    CGContextSetBlendMode(ctx, kCGBlendModeNormal);
}

/* ---- emitter ---- */

static void emit_bytes(const char *name, const unsigned char *d, unsigned n)
{
    unsigned i;
    printf("static const unsigned char %s[%u] = {\n", name, n ? n : 1);
    for (i = 0; i < n; ++i) {
        if (i % 12 == 0) printf("    ");
        printf("0x%02x,", d[i]);
        if (i % 12 == 11) printf("\n");
    }
    if (n % 12) printf("\n");
    printf("};\n\n");
}

static void emit_font(struct fontout *fo)
{
    char gname[64], dname[64];
    unsigned i;
    snprintf(gname, sizeof(gname), "%s_glyphs", fo->name);
    snprintf(dname, sizeof(dname), "%s_data", fo->name);

    printf("static const struct glyph_info %s[%d] = {\n", gname, NGLYPH);
    for (i = 0; i < NGLYPH; ++i) {
        struct glyph *g = &fo->g[i];
        printf("    { %u, %u, %u, %d, %d, %u },%s\n", g->off, g->w, g->h,
               g->xoff, g->yoff, g->adv,
               i == NGLYPH - 1 ? "   /* 0x7e '~' */" : "");
    }
    printf("};\n\n");
    emit_bytes(dname, fo->data, fo->datalen);
    printf("static const struct bitmap_font %s = {\n"
           "    %u, %u, %s, %s\n};\n\n",
           fo->name, fo->ascent, fo->line_height, gname, dname);
}

int main(void)
{
    struct fontout title, body;
    unsigned char *ios, *alpine;

    memset(&title, 0, sizeof(title));
    memset(&body, 0, sizeof(body));
    title.name = "font_title";
    body.name = "font_body";

    build_font(&title, "HelveticaNeue-Medium", 18.0);
    build_font(&body, "HelveticaNeue", 12.0);
    ios = raster_icon(draw_ios);
    alpine = raster_icon(draw_alpine);

    printf("/* generated by picker/gen_assets.c — do not edit */\n"
           "#ifndef N72_PICKER_ASSETS_H\n"
           "#define N72_PICKER_ASSETS_H\n"
           "\n"
           "#ifdef HOST_PREVIEW\n"
           "#include <stdint.h>\n"
           "#else\n"
           "typedef unsigned char  uint8_t;\n"
           "typedef signed char    int8_t;\n"
           "typedef unsigned short uint16_t;\n"
           "#endif\n"
           "\n"
           "struct glyph_info {\n"
           "    uint16_t off;   /* byte offset into font->data */\n"
           "    uint8_t  w;     /* cropped bitmap width in px */\n"
           "    uint8_t  h;     /* cropped bitmap height in px */\n"
           "    int8_t   xoff;  /* draw x = pen_x + xoff */\n"
           "    int8_t   yoff;  /* draw y = baseline_y - yoff */\n"
           "    uint8_t  adv;   /* pen_x += adv */\n"
           "};\n"
           "\n"
           "struct bitmap_font {\n"
           "    uint8_t ascent;\n"
           "    uint8_t line_height;\n"
           "    const struct glyph_info *glyphs;\n"
           "    const uint8_t *data;\n"
           "};\n"
           "\n");

    emit_font(&title);
    emit_font(&body);
    emit_bytes("icon_ios", ios, 40 * 40);
    emit_bytes("icon_alpine", alpine, 40 * 40);

    printf("#endif /* N72_PICKER_ASSETS_H */\n");

    free(title.data);
    free(body.data);
    free(ios);
    free(alpine);
    return 0;
}
