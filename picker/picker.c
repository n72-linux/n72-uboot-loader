/* picker.c — interactive boot-time OS picker (N72, iOS 4.2.1)
 *
 * Deployed as /sbin/n72-picker and spawned by PID 1 (/usr/lib/kern_sploit)
 * via fork() + execve(). Displays an iOS 4.2.1 / Alpine Linux menu on the
 * existing boot framebuffer, waits for Vol +/- and Home/Power over
 * IOHIDEventSystem, and exits with the selection as the status code:
 *
 *     0 = boot iOS 4.2.1        1 = boot Alpine Linux
 *
 * Every failure path exits 0 so PID 1 falls back to stock iOS.
 *
 * Builds two ways:
 *   - freestanding armv6/iOS 4.2 (default): clang + picker/{libSystem,libgcc_s}.tbd
 *   - macOS host preview (-DHOST_PREVIEW): renders four PPM frames
 *
 * See docs/PICKER.md for the layout/ABI contract.
 */

#ifdef HOST_PREVIEW
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#endif

#include "assets.h"      /* uint8_t/int8_t/uint16_t + glyph tables */

#ifndef HOST_PREVIEW
typedef unsigned int   uint32_t;
typedef signed int     int32_t;
typedef unsigned long long uint64_t;
typedef unsigned int   mach_port_t;

int      printf(const char *, ...);
int      puts(const char *);
void    *memset(void *, int, unsigned long);
void    *memcpy(void *, const void *, unsigned long);
int      open(const char *, int, ...);
int      close(int);
long     read(int, void *, unsigned long);
void     exit(int);
void     _exit(int);
int      usleep(unsigned int);
void    *dlopen(const char *, int);
void    *dlsym(void *, const char *);
int      dlclose(void *);

extern mach_port_t mach_task_self_;
extern uint64_t mach_absolute_time(void);
struct mach_timebase { uint32_t numer, denom; };
extern int mach_timebase_info(struct mach_timebase *);
#endif

/* ------------------------------------------------------------------ */
/* palette (0x00RRGGBB)                                               */

#define COL_BG            0x11101Au
#define COL_CARD_SEL      0x1D1B2Du
#define COL_CARD_IDLE     0x151421u
#define COL_BORDER_IDLE   0x28263Au
#define COL_ACCENT_IOS    0x5898FFu
#define COL_TILE_IOS      0x3B7BF2u
#define COL_ACCENT_LINUX  0x2FD396u
#define COL_TILE_LINUX    0x22B983u
#define COL_TEXT_BRIGHT   0xF4F6FAu
#define COL_TEXT_SUB      0x9CA2B8u
#define COL_TEXT_DIM      0x8C91A6u
#define COL_TEXT_MUTED    0x686D82u
#define COL_BAR_TRACK     0x252336u
#define COL_WHITE         0xFFFFFFu

#define FB_W 320
#define FB_H 480

static uint32_t fb_back[FB_W * FB_H];   /* 0x00RRGGBB, .bss (0 file bytes) */

/* ------------------------------------------------------------------ */
/* software rasterizer                                                */

static inline uint32_t
blend_rgb(uint32_t bg, uint32_t fg, uint8_t a)
{
    uint32_t inv, r, g, b;
    if (a == 0)   return bg;
    if (a == 255) return fg;
    inv = 255u - a;
    r = (((bg >> 16) & 0xffu) * inv + ((fg >> 16) & 0xffu) * a + 127u) / 255u;
    g = (((bg >>  8) & 0xffu) * inv + ((fg >>  8) & 0xffu) * a + 127u) / 255u;
    b = (( bg        & 0xffu) * inv + ( fg        & 0xffu) * a + 127u) / 255u;
    return (r << 16) | (g << 8) | b;
}

/* dim toward a target (t = 0 keeps `c`, 255 is `toward`) */
static inline uint32_t
mix_rgb(uint32_t c, uint32_t toward, uint8_t t)
{
    return blend_rgb(c, toward, t);
}

static inline void
put_px(int x, int y, uint32_t c)
{
    if ((unsigned)x < FB_W && (unsigned)y < FB_H)
        fb_back[y * FB_W + x] = c;
}

static inline void
blend_px(int x, int y, uint32_t c, uint8_t a)
{
    if ((unsigned)x < FB_W && (unsigned)y < FB_H)
        fb_back[y * FB_W + x] = blend_rgb(fb_back[y * FB_W + x], c, a);
}

static void
fill_rect(int x, int y, int w, int h, uint32_t c)
{
    int px, py;
    for (py = y; py < y + h; ++py)
        for (px = x; px < x + w; ++px)
            put_px(px, py, c);
}

/* Coverage (0..255) of the rounded rect (x,y,w,h,r) at pixel (px,py).
 * Straight edges are exact; the four r*r corner squares use 4x4
 * supersampling in 1/8-px integer units (no sqrt, no floats). */
static int
rrect_cov(int x, int y, int w, int h, int r, int px, int py)
{
    int lx, ty, left, right, top, bottom;

    if (px < x || px >= x + w || py < y || py >= y + h) return 0;
    if (r <= 0) return 255;
    if (r > w / 2) r = w / 2;
    if (r > h / 2) r = h / 2;
    if (r <= 0) return 255;

    lx = px - x;
    ty = py - y;
    left = lx < r;
    right = lx >= w - r;
    top = ty < r;
    bottom = ty >= h - r;
    if ((left || right) && (top || bottom)) {
        int cx = (left ? x + r : x + w - r) * 8;
        int cy = (top ? y + r : y + h - r) * 8;
        int rr = (r * 8) * (r * 8);
        int i, j, cnt = 0;
        for (j = 0; j < 4; ++j)
            for (i = 0; i < 4; ++i) {
                int dx = (px * 8 + 2 * i + 1) - cx;
                int dy = (py * 8 + 2 * j + 1) - cy;
                if (dx * dx + dy * dy <= rr) ++cnt;
            }
        return (cnt * 255 + 8) / 16;
    }
    return 255;
}

static void
draw_rrect(int x, int y, int w, int h, int r, uint32_t fill,
           int border_w, uint32_t border_col)
{
    int px, py;
    for (py = y; py < y + h; ++py)
        for (px = x; px < x + w; ++px) {
            int co = rrect_cov(x, y, w, h, r, px, py);
            if (!co) continue;
            if (border_w > 0) {
                int ci = rrect_cov(x + border_w, y + border_w,
                                   w - 2 * border_w, h - 2 * border_w,
                                   r - border_w, px, py);
                if (ci == 255) {
                    put_px(px, py, fill);
                } else {
                    blend_px(px, py, border_col, (uint8_t)co);
                    if (ci > 0) blend_px(px, py, fill, (uint8_t)ci);
                }
            } else if (co == 255) {
                put_px(px, py, fill);
            } else {
                blend_px(px, py, fill, (uint8_t)co);
            }
        }
}

static void
draw_alpha_mask(int x, int y, int w, int h, const uint8_t *mask,
                uint32_t color, int opacity)
{
    int i, j;
    for (j = 0; j < h; ++j)
        for (i = 0; i < w; ++i) {
            unsigned a = ((unsigned)mask[j * w + i] * (unsigned)opacity + 127u) / 255u;
            if (a) blend_px(x + i, y + j, color, (uint8_t)a);
        }
}

static int
text_width(const struct bitmap_font *f, const char *s)
{
    int w = 0;
    while (*s) {
        unsigned c = (unsigned char)*s++;
        if (c < 0x20 || c > 0x7e) continue;
        w += f->glyphs[c - 0x20].adv;
    }
    return w;
}

static void
draw_text(const struct bitmap_font *f, int x, int baseline, const char *s,
          uint32_t color)
{
    int pen = x;
    while (*s) {
        unsigned c = (unsigned char)*s++;
        const struct glyph_info *g;
        if (c < 0x20 || c > 0x7e) continue;
        g = &f->glyphs[c - 0x20];
        if (g->w && g->h)
            draw_alpha_mask(pen + g->xoff, baseline - g->yoff,
                            g->w, g->h, f->data + g->off, color, 255);
        pen += g->adv;
    }
}

/* ------------------------------------------------------------------ */
/* scene                                                              */

static const int card_y[2]   = { 126, 232 };
static const int tile_y[2]   = { 150, 256 };
static const int title_base[2] = { 167, 273 };
static const int sub_base[2]   = { 189, 295 };
static const char *card_title[2] = { "iOS 4.2.1", "Alpine Linux" };
static const char *card_sub[2]   = { "Stock Darwin (8C148)",
                                     "Linux 6.14 - ext4 root" };
static const uint32_t accent_col[2] = { COL_ACCENT_IOS, COL_ACCENT_LINUX };
static const uint32_t tile_col[2]   = { COL_TILE_IOS, COL_TILE_LINUX };
static const uint8_t *const icon_col[2] = { icon_ios, icon_alpine };

static char *
str_put(char *d, const char *s)
{
    while (*s) *d++ = *s++;
    *d = 0;
    return d;
}

static char *
str_udec(char *d, unsigned v)
{
    char tmp[12];
    int n = 0;
    if (v == 0) { *d++ = '0'; *d = 0; return d; }
    while (v) { tmp[n++] = (char)('0' + v % 10u); v /= 10u; }
    while (n) *d++ = tmp[--n];
    *d = 0;
    return d;
}

static void
status_text(char *buf, int sel, int timer_active, uint32_t rem_ms, int commit)
{
    const char *name = sel ? "Alpine Linux" : "iOS 4.2.1";
    char *p = buf;
    if (commit) {
        p = str_put(p, "Starting ");
        p = str_put(p, name);
        str_put(p, "...");
    } else if (timer_active) {
        p = str_put(p, "Booting ");
        p = str_put(p, name);
        p = str_put(p, " in ");
        p = str_udec(p, (rem_ms + 999u) / 1000u);
        str_put(p, "s");
    } else {
        str_put(p, "Press Home to boot");
    }
}

static void
draw_scene(int sel, int timer_active, uint32_t rem_ms, uint32_t total_ms,
           int commit)
{
    char buf[64];
    int i, x;

    fill_rect(0, 0, FB_W, FB_H, COL_BG);

    draw_text(&font_body, 24, 26, "iPod touch", COL_TEXT_MUTED);
    x = 296 - text_width(&font_body, "N72AP");
    draw_text(&font_body, x, 26, "N72AP", COL_TEXT_MUTED);

    x = (FB_W - text_width(&font_title, "Select OS")) / 2;
    draw_text(&font_title, x, 86, "Select OS", COL_TEXT_BRIGHT);

    for (i = 0; i < 2; ++i) {
        int on = (sel == i);
        uint32_t tc;

        draw_rrect(24, card_y[i], 272, 88, 16,
                   on ? COL_CARD_SEL : COL_CARD_IDLE,
                   on ? 2 : 1, on ? accent_col[i] : COL_BORDER_IDLE);

        tc = on ? tile_col[i] : mix_rgb(tile_col[i], COL_CARD_IDLE, 166);
        draw_rrect(40, tile_y[i], 40, 40, 11, tc, 0, 0);
        draw_alpha_mask(40, tile_y[i], 40, 40, icon_col[i], COL_WHITE,
                        on ? 255 : 160);

        draw_text(&font_title, 96, title_base[i], card_title[i],
                  on ? COL_TEXT_BRIGHT : COL_TEXT_DIM);
        draw_text(&font_body, 96, sub_base[i], card_sub[i],
                  on ? COL_TEXT_SUB : COL_TEXT_MUTED);
    }

    status_text(buf, sel, timer_active, rem_ms, commit);
    x = (FB_W - text_width(&font_body, buf)) / 2;
    draw_text(&font_body, x, 376, buf,
              commit ? COL_TEXT_BRIGHT : COL_TEXT_SUB);

    if (timer_active && total_ms > 0 && !commit) {
        uint32_t w;
        if (rem_ms > total_ms) rem_ms = total_ms;
        w = (200u * rem_ms) / total_ms;
        draw_rrect(60, 396, 200, 4, 2, COL_BAR_TRACK, 0, 0);
        if (w) draw_rrect(60, 396, (int)w, 4, 2, accent_col[sel], 0, 0);
    }

    if (!commit) {
        const char *hint = "Vol +/- Move   Home Boot";
        x = (FB_W - text_width(&font_body, hint)) / 2;
        draw_text(&font_body, x, 450, hint, COL_TEXT_MUTED);
    }
}

/* ------------------------------------------------------------------ */
/* host preview                                                       */

#ifdef HOST_PREVIEW

static const char *g_preview_path;

static int
fb_present(void)
{
    FILE *fp = fopen(g_preview_path, "wb");
    int x, y;
    if (!fp) return -1;
    fprintf(fp, "P6\n%d %d\n255\n", FB_W, FB_H);
    for (y = 0; y < FB_H; ++y)
        for (x = 0; x < FB_W; ++x) {
            uint32_t c = fb_back[y * FB_W + x];
            fputc((int)((c >> 16) & 0xffu), fp);
            fputc((int)((c >>  8) & 0xffu), fp);
            fputc((int)( c        & 0xffu), fp);
        }
    fclose(fp);
    return 0;
}

static void
preview_frame(const char *path, int sel, int timer_active, uint32_t rem,
              uint32_t total, int commit)
{
    g_preview_path = path;
    draw_scene(sel, timer_active, rem, total, commit);
    if (fb_present() != 0)
        fprintf(stderr, "preview: cannot write %s\n", path);
    else
        printf("preview: %s\n", path);
}

int
main(void)
{
    preview_frame("picker/preview_ios.ppm",    0, 1, 3000, 5000, 0);
    preview_frame("picker/preview_linux.ppm",  1, 1, 3000, 5000, 0);
    preview_frame("picker/preview_paused.ppm", 1, 0,    0,    0, 0);
    preview_frame("picker/preview_commit.ppm", 0, 0,    0,    0, 1);
    return 0;
}

#else  /* ---------------- device build ---------------- */

/* ---- framebuffer adapter (IOMobileFramebuffer / CoreSurface) ---- */

#define F_BGRA 0x42475241u
#define F_565  0x4c353635u

static void *iokit_h, *iomfb_h, *cs_h;
static unsigned fb_conn;
static void *fb_surface;
static uint32_t fb_stride, fb_fmt;

static void *(*io_service_matching)(const char *);
static unsigned (*io_get_matching_service)(unsigned, void *);
static int (*io_object_release)(unsigned);
static int (*io_service_close)(unsigned);
static int (*iomfb_open)(unsigned, mach_port_t, unsigned, unsigned *);
static int (*iomfb_layer_surface)(unsigned, unsigned, void **);
static int (*cs_lock)(void *, unsigned);
static int (*cs_unlock)(void *);
static void *(*cs_base)(void *);
static unsigned (*cs_width)(void *);
static unsigned (*cs_height)(void *);
static unsigned (*cs_stride)(void *);
static unsigned (*cs_alloc)(void *);
static unsigned (*cs_fmt)(void *);
static unsigned (*cs_bpe)(void *);

static int
load_fb_apis(void)
{
    iokit_h = dlopen("/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", 2);
    if (!iokit_h) return -1;
    iomfb_h = dlopen("/System/Library/PrivateFrameworks/"
                     "IOMobileFramebuffer.framework/IOMobileFramebuffer", 2);
    if (!iomfb_h) return -1;
    cs_h = dlopen("/System/Library/PrivateFrameworks/"
                  "CoreSurface.framework/CoreSurface", 2);
    if (!cs_h) return -1;

    io_service_matching     = dlsym(iokit_h, "IOServiceMatching");
    io_get_matching_service = dlsym(iokit_h, "IOServiceGetMatchingService");
    io_object_release       = dlsym(iokit_h, "IOObjectRelease");
    io_service_close        = dlsym(iokit_h, "IOServiceClose");

    iomfb_open          = dlsym(iomfb_h, "IOMobileFramebufferOpen");
    iomfb_layer_surface = dlsym(iomfb_h, "IOMobileFramebufferGetLayerDefaultSurface");

    cs_lock   = dlsym(cs_h, "CoreSurfaceBufferLock");
    cs_unlock = dlsym(cs_h, "CoreSurfaceBufferUnlock");
    cs_base   = dlsym(cs_h, "CoreSurfaceBufferGetBaseAddress");
    cs_width  = dlsym(cs_h, "CoreSurfaceBufferGetWidth");
    cs_height = dlsym(cs_h, "CoreSurfaceBufferGetHeight");
    cs_stride = dlsym(cs_h, "CoreSurfaceBufferGetBytesPerRow");
    cs_alloc  = dlsym(cs_h, "CoreSurfaceBufferGetAllocSize");
    cs_fmt    = dlsym(cs_h, "CoreSurfaceBufferGetPixelFormatType");
    cs_bpe    = dlsym(cs_h, "CoreSurfaceBufferGetBytesPerElement");

    if (!io_service_matching || !io_get_matching_service || !io_object_release ||
        !io_service_close || !iomfb_open || !iomfb_layer_surface ||
        !cs_lock || !cs_unlock || !cs_base || !cs_width || !cs_height ||
        !cs_stride || !cs_alloc || !cs_fmt || !cs_bpe)
        return -1;
    return 0;
}

static void
fb_close(void)
{
    /* the surface is already unlocked after every fb_present(); do not
     * unlock again (double-unlock) and never free() a framework object */
    fb_surface = 0;
    if (fb_conn) {
        io_service_close(fb_conn);
        fb_conn = 0;
    }
}

static int
fb_open(void)
{
    unsigned svc = 0, w, h, stride, alloc, fmt, bpe, cpp;
    void *m, *base;

    if (load_fb_apis() != 0) return -1;

    /* actual N72AP class first, legacy name second */
    m = io_service_matching("AppleM2CLCD");
    if (m) svc = io_get_matching_service(0, m);
    if (!svc) {
        m = io_service_matching("AppleCLCD");
        if (m) svc = io_get_matching_service(0, m);
    }
    if (!svc) return -1;

    if (iomfb_open(svc, mach_task_self_, 0, &fb_conn) != 0 || !fb_conn) {
        io_object_release(svc);
        return -1;
    }
    io_object_release(svc);

    if (iomfb_layer_surface(fb_conn, 0, &fb_surface) != 0 || !fb_surface) {
        fb_close();
        return -1;
    }

    w = cs_width(fb_surface);
    h = cs_height(fb_surface);
    stride = cs_stride(fb_surface);
    alloc = cs_alloc(fb_surface);
    fmt = cs_fmt(fb_surface);
    bpe = cs_bpe(fb_surface);

    printf("n72-picker: surface %ux%u stride %u alloc %u fmt %08x bpe %u\n",
           w, h, stride, alloc, fmt, bpe);

    cpp = (fmt == F_BGRA) ? 4u : (fmt == F_565) ? 2u : 0u;
    if (!cpp || bpe != cpp)                         goto bad;
    if (w != FB_W || h != FB_H)                     goto bad;
    if (stride < w * cpp || stride > 65535u)        goto bad;
    if (stride > alloc / FB_H)                      goto bad;

    if (cs_lock(fb_surface, 3) != 0)                goto bad;
    base = cs_base(fb_surface);
    if (!base) { cs_unlock(fb_surface);             goto bad; }
    cs_unlock(fb_surface);

    fb_stride = stride;
    fb_fmt = fmt;
    return 0;

bad:
    fb_close();
    return -1;
}

/* lock -> blit -> unlock per frame (never held across a wait) */
static int
fb_present(void)
{
    volatile uint8_t *base;
    int x, y;

    if (!fb_surface) return -1;
    if (cs_lock(fb_surface, 3) != 0) return -1;
    base = (volatile uint8_t *)cs_base(fb_surface);
    if (base) {
        for (y = 0; y < FB_H; ++y) {
            const uint32_t *src = &fb_back[y * FB_W];
            volatile uint8_t *dst = base + (uint32_t)y * fb_stride;
            if (fb_fmt == F_BGRA) {
                volatile uint32_t *d32 = (volatile uint32_t *)dst;
                for (x = 0; x < FB_W; ++x)
                    d32[x] = 0xFF000000u | src[x];
            } else {
                volatile uint16_t *d16 = (volatile uint16_t *)dst;
                for (x = 0; x < FB_W; ++x) {
                    uint32_t c = src[x];
                    d16[x] = (uint16_t)((((c >> 16) & 0xf8u) << 8) |
                                        (((c >>  8) & 0xfcu) << 3) |
                                        (( c        & 0xf8u) >> 3));
                }
            }
        }
    }
    cs_unlock(fb_surface);
    return base ? 0 : -1;
}

/* ---- buttons (IOHIDEventSystem) ---- */

#define K_HID_EVT_KEYBOARD      3u
#define K_HID_FIELD_USAGE_PAGE  ((K_HID_EVT_KEYBOARD << 16) | 0u)
#define K_HID_FIELD_USAGE       ((K_HID_EVT_KEYBOARD << 16) | 1u)
#define K_HID_FIELD_DOWN        ((K_HID_EVT_KEYBOARD << 16) | 2u)

#define HID_PAGE_CONSUMER  0x0Cu
#define HID_USE_POWER      0x30u
#define HID_USE_HOME       0x40u
#define HID_USE_VOL_UP     0xE9u
#define HID_USE_VOL_DOWN   0xEAu

#define BTN_VOL_UP   1
#define BTN_VOL_DOWN 2
#define BTN_HOME     3
#define BTN_POWER    4

typedef int (*hid_cb_t)(void *, void *, void *, void *);

static void *hid_sys;
static void *(*hid_create)(void *);
static int   (*hid_open)(void *, hid_cb_t, void *, void *, void *);
static void  (*hid_close)(void *, void *);
static uint32_t (*hid_type)(void *);
static int   (*hid_int)(void *, uint32_t);
static int   (*cf_runloop)(void *, double, int);
static void  (*cf_release)(void *);
static void  *cf_mode;

struct btn_ev { uint8_t btn; uint8_t down; uint32_t ms; };

static struct btn_ev ring[16];
static volatile uint32_t ring_head, ring_tail;

static struct mach_timebase g_tb;
static uint64_t g_start_ticks;

static uint32_t
now_ms(void)
{
    uint64_t dt = mach_absolute_time() - g_start_ticks;
    uint64_t ns;
    uint32_t numer = g_tb.numer ? g_tb.numer : 1u;
    uint32_t denom = g_tb.denom ? g_tb.denom : 1u;

    /* split division so a large dt cannot overflow 64 bits */
    ns = (dt / denom) * numer + ((dt % denom) * numer) / denom;
    return (uint32_t)(ns / 1000000ULL);
}

static int
hid_cb(void *target, void *refcon, void *service, void *event)
{
    uint32_t type;
    int page, usage, down, btn = 0;
    uint32_t h;

    (void)target; (void)refcon; (void)service;

    type = hid_type(event);
    if (type != K_HID_EVT_KEYBOARD) return 0;

    page  = hid_int(event, K_HID_FIELD_USAGE_PAGE);
    usage = hid_int(event, K_HID_FIELD_USAGE);
    down  = hid_int(event, K_HID_FIELD_DOWN);

    if (page == HID_PAGE_CONSUMER) {
        if      (usage == HID_USE_VOL_UP)   btn = BTN_VOL_UP;
        else if (usage == HID_USE_VOL_DOWN) btn = BTN_VOL_DOWN;
        else if (usage == HID_USE_HOME)     btn = BTN_HOME;
        else if (usage == HID_USE_POWER)    btn = BTN_POWER;
    }
    if (!btn) return 0;

    h = ring_head;
    if (h - ring_tail >= 16u) return 1;         /* drop on overflow */
    ring[h & 15u].btn  = (uint8_t)btn;
    ring[h & 15u].down = (uint8_t)(down ? 1 : 0);
    ring[h & 15u].ms   = now_ms();
    __asm__ volatile("" ::: "memory");          /* publish entry before head */
    ring_head = h + 1u;
    return 1;                                   /* event consumed */
}

static int
hid_init(void)
{
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", 2);
    void *cf = dlopen("/System/Library/Frameworks/"
                      "CoreFoundation.framework/CoreFoundation", 2);
    void **mode_sym;

    if (!iokit || !cf) return -1;

    hid_create = dlsym(iokit, "IOHIDEventSystemCreate");
    hid_open   = dlsym(iokit, "IOHIDEventSystemOpen");
    hid_close  = dlsym(iokit, "IOHIDEventSystemClose");
    hid_type   = dlsym(iokit, "IOHIDEventGetType");
    hid_int    = dlsym(iokit, "IOHIDEventGetIntegerValue");
    cf_runloop = dlsym(cf, "CFRunLoopRunInMode");
    cf_release = dlsym(cf, "CFRelease");
    mode_sym   = (void **)dlsym(cf, "kCFRunLoopDefaultMode");

    /* kCFRunLoopDefaultMode is a global CFStringRef, not a function */
    cf_mode = mode_sym ? *mode_sym : 0;

    if (!hid_create || !hid_open || !hid_close || !hid_type || !hid_int ||
        !cf_runloop || !cf_release || !cf_mode)
        return -1;

    hid_sys = hid_create(0);
    if (!hid_sys) return -1;
    /* IOHIDEventSystemOpen returns Boolean: nonzero = success, 0 = failure */
    if (!hid_open(hid_sys, hid_cb, 0, 0, 0)) {
        cf_release(hid_sys);
        hid_sys = 0;
        return -1;
    }
    return 0;
}

static int
streq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

static int
strneq(const char *a, const char *b, int n)
{
    int i;
    for (i = 0; i < n; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

/* ---- /kloader/boot.cfg (read-only, <= 512 bytes) ---- */

static int cfg_default;      /* 0 = iOS, 1 = linux */
static unsigned cfg_timeout = 5;

static void
parse_cfg_line(const char *p, int n)
{
    int i = 0, ks, vs, ke, vlen;

    while (i < n && (p[i] == ' ' || p[i] == '\t')) ++i;
    if (i >= n || p[i] == '#') return;

    ks = i;
    while (i < n && p[i] != '=') ++i;
    if (i >= n) return;
    ke = i;
    vs = i + 1;

    while (ke > ks && (p[ke - 1] == ' ' || p[ke - 1] == '\t')) --ke;
    while (vs < n && (p[vs] == ' ' || p[vs] == '\t')) ++vs;
    while (n > vs && (p[n - 1] == ' ' || p[n - 1] == '\t' ||
                      p[n - 1] == '\r' || p[n - 1] == '\n')) --n;
    vlen = n - vs;

    if (ke - ks == 7 && strneq(p + ks, "default", 7)) {
        cfg_default = (vlen >= 5 && strneq(p + vs, "linux", 5)) ? 1 : 0;
    } else if (ke - ks == 7 && strneq(p + ks, "timeout", 7)) {
        unsigned v = 0;
        int any = 0, k;
        for (k = 0; k < vlen; ++k) {
            if (p[vs + k] < '0' || p[vs + k] > '9') break;
            if (v < 1000u) v = v * 10u + (unsigned)(p[vs + k] - '0');
            any = 1;
        }
        if (any) cfg_timeout = v > 30u ? 30u : v;
    }
}

static void
parse_cfg(void)
{
    char buf[512];
    int fd = open("/kloader/boot.cfg", 0);
    int n, i = 0;

    if (fd < 0) return;
    n = (int)read(fd, buf, sizeof(buf));
    close(fd);
    if (n <= 0) return;
    while (i < n) {
        int j = i;
        while (j < n && buf[j] != '\n') ++j;
        parse_cfg_line(buf + i, j - i);
        i = j + 1;
    }
}

/* ---- state machine ---- */

static int  sel;
static int  timer_active;
static uint32_t deadline_ms, idle_deadline_ms, start_ms;
static int  commit_sel;             /* -1 = none */
static int  need_draw;
static uint32_t last_draw_ms;
static uint32_t last_edge_ms[5];
static int  have_edge[5];
static int  dry_run;

static int
edge_ok(int btn, uint32_t ms)
{
    if (have_edge[btn] && (uint32_t)(ms - last_edge_ms[btn]) < 30u)
        return 0;
    have_edge[btn] = 1;
    last_edge_ms[btn] = ms;
    return 1;
}

static void
press_btn(int btn, uint32_t ms)
{
    /* escape hatch: Vol- within the first 250 ms (or held at entry, whose
     * first delivered edge lands inside this window) forces iOS */
    if (btn == BTN_VOL_DOWN && (uint32_t)(ms - start_ms) < 250u) {
        commit_sel = 0;
        return;
    }
    if (btn == BTN_VOL_UP || btn == BTN_VOL_DOWN) {
        sel ^= 1;
        timer_active = 0;                 /* cancel the countdown */
        idle_deadline_ms = ms + 60000u;   /* 60 s interactive cap */
        need_draw = 1;
        return;
    }
    commit_sel = sel;                     /* Home / Power commit */
}

static void
commit_and_exit(int which)
{
    draw_scene(which, 0, 0, 0, 1);
    fb_present();
    fb_close();
    if (hid_sys) {
        hid_close(hid_sys, 0);
        cf_release(hid_sys);
        hid_sys = 0;
    }
    if (dry_run) {
        printf("dry-run: would boot %s (exit %d)\n",
               which ? "Alpine Linux" : "iOS 4.2.1", which);
        _exit(0);
    }
    _exit(which);
}

int
main(int argc, char **argv)
{
    int i;
    uint32_t now;

    for (i = 1; i < argc; ++i)
        if (streq(argv[i], "--dry-run")) dry_run = 1;

    mach_timebase_info(&g_tb);
    g_start_ticks = mach_absolute_time();

    parse_cfg();

    if (fb_open() != 0) {
        printf("n72-picker: no usable framebuffer, booting iOS\n");
        _exit(0);
    }

    if (hid_init() != 0) {
        /* fail closed to iOS whenever buttons are unavailable */
        printf("n72-picker: no HID event system, failing closed to iOS\n");
        draw_scene(0, 0, 0, 0, 1);
        fb_present();
        usleep(1000000);
        commit_and_exit(0);
    }

    sel = cfg_default;
    timer_active = (cfg_timeout > 0);
    start_ms = now_ms();
    deadline_ms = start_ms + cfg_timeout * 1000u;
    idle_deadline_ms = start_ms + 60000u;
    commit_sel = -1;
    need_draw = 1;

    printf("n72-picker: sel=%d timeout=%u dry=%d\n",
           sel, cfg_timeout, dry_run);

    for (;;) {
        uint32_t head;

        now = now_ms();

        head = ring_head;
        __asm__ volatile("" ::: "memory");      /* pair with hid_cb publish */
        while (ring_tail != head) {
            struct btn_ev e = ring[ring_tail & 15u];
            ++ring_tail;
            if (!e.down) continue;
            if (!edge_ok(e.btn, e.ms)) continue;
            press_btn(e.btn, e.ms);
        }

        if (commit_sel < 0) {
            if (timer_active &&
                (int32_t)(now - deadline_ms) >= 0)
                commit_sel = sel;
            else if (!timer_active &&
                     (int32_t)(now - idle_deadline_ms) >= 0)
                commit_sel = 0;        /* iOS safety fallback */
        }
        if (commit_sel >= 0)
            commit_and_exit(commit_sel);

        if (need_draw ||
            (timer_active && (uint32_t)(now - last_draw_ms) >= 100u)) {
            uint32_t rem = 0;
            if (timer_active) {
                int32_t left = (int32_t)(deadline_ms - now);
                rem = left > 0 ? (uint32_t)left : 0u;
            }
            draw_scene(sel, timer_active, rem, cfg_timeout * 1000u, 0);
            fb_present();
            need_draw = 0;
            last_draw_ms = now;
        }

        cf_runloop(cf_mode, 0.05, 1);
    }
}

#endif /* HOST_PREVIEW */
