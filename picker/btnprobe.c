/* btnprobe.c — Phase 0 live IOHIDEvent probe (N72, iOS 4.2.1)
 *
 * Prints every HID event for 15 s so the exact (type, usage page, usage,
 * down) tuple for Vol+, Vol-, Home and Power can be confirmed on the device
 * before picker.c's button map is trusted. Zero boot risk: it is a plain
 * userland binary run over USB SSH, it never touches boot state.
 *
 *   make btnprobe
 *   scp picker/btnprobe.bin root@127.0.0.1:/tmp/btnprobe
 *   ssh root@127.0.0.1 /tmp/btnprobe
 *
 * Expected (to confirm): consumer page 0x0C, Power 0x30, Home 0x40,
 * Vol+ 0xE9, Vol- 0xEA, keyboard event type 3.
 */
typedef unsigned char  uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int   uint32_t;
typedef unsigned int   mach_port_t;

int    printf(const char *, ...);
int    puts(const char *);
void   _exit(int);
void  *dlopen(const char *, int);
void  *dlsym(void *, const char *);
int    dlclose(void *);

#define K_HID_EVT_KEYBOARD      3u
#define K_HID_FIELD_USAGE_PAGE  ((K_HID_EVT_KEYBOARD << 16) | 0u)
#define K_HID_FIELD_USAGE       ((K_HID_EVT_KEYBOARD << 16) | 1u)
#define K_HID_FIELD_DOWN        ((K_HID_EVT_KEYBOARD << 16) | 2u)

typedef int (*hid_cb_t)(void *, void *, void *, void *);

static void *(*hid_create)(void *);
static int   (*hid_open)(void *, hid_cb_t, void *, void *, void *);
static void  (*hid_close)(void *, void *);
static uint32_t (*hid_type)(void *);
static int   (*hid_int)(void *, uint32_t);
static int   (*cf_runloop)(void *, double, int);
static void  (*cf_release)(void *);

static int
cb(void *target, void *refcon, void *service, void *event)
{
    uint32_t type;
    int page, usage, down;
    (void)target; (void)refcon; (void)service;

    type  = hid_type(event);
    page  = hid_int(event, K_HID_FIELD_USAGE_PAGE);
    usage = hid_int(event, K_HID_FIELD_USAGE);
    down  = hid_int(event, K_HID_FIELD_DOWN);
    printf("evt type=%u page=0x%x usage=0x%x down=%d\n",
           type, page, usage, down);
    return 0;
}

int
main(void)
{
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", 2);
    void *cf = dlopen("/System/Library/Frameworks/"
                      "CoreFoundation.framework/CoreFoundation", 2);
    void **mode_sym;
    void *mode, *sys;
    int i;

    if (!iokit || !cf) {
        printf("btnprobe: dlopen failed (iokit=%p cf=%p)\n", iokit, cf);
        _exit(1);
    }

    hid_create = dlsym(iokit, "IOHIDEventSystemCreate");
    hid_open   = dlsym(iokit, "IOHIDEventSystemOpen");
    hid_close  = dlsym(iokit, "IOHIDEventSystemClose");
    hid_type   = dlsym(iokit, "IOHIDEventGetType");
    hid_int    = dlsym(iokit, "IOHIDEventGetIntegerValue");
    cf_runloop = dlsym(cf, "CFRunLoopRunInMode");
    cf_release = dlsym(cf, "CFRelease");
    mode_sym   = (void **)dlsym(cf, "kCFRunLoopDefaultMode");

    printf("btnprobe: syms create=%p open=%p close=%p type=%p int=%p "
           "runloop=%p release=%p mode_sym=%p\n",
           (void *)hid_create, (void *)hid_open, (void *)hid_close,
           (void *)hid_type, (void *)hid_int, (void *)cf_runloop,
           (void *)cf_release, (void *)mode_sym);

    if (!hid_create || !hid_open || !hid_close || !hid_type || !hid_int ||
        !cf_runloop || !cf_release || !mode_sym) {
        printf("btnprobe: missing symbol\n");
        _exit(1);
    }

    mode = *mode_sym;               /* global CFStringRef, dereference once */
    if (!mode) {
        printf("btnprobe: default run-loop mode is NULL\n");
        _exit(1);
    }

    sys = hid_create(0);
    if (!sys) {
        printf("btnprobe: IOHIDEventSystemCreate failed\n");
        _exit(1);
    }
    /* IOHIDEventSystemOpen returns Boolean: nonzero = success, 0 = failure */
    if (!hid_open(sys, cb, 0, 0, 0)) {
        printf("btnprobe: IOHIDEventSystemOpen failed (returned 0)\n");
        cf_release(sys);
        _exit(1);
    }

    printf("btnprobe: listening 15 s — press Vol+, Vol-, Home, Power\n");
    for (i = 0; i < 60; ++i)
        cf_runloop(mode, 0.25, 0);
    printf("btnprobe: done\n");

    hid_close(sys, 0);
    cf_release(sys);
    return 0;
}
