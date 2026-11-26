/* N72Boot.c — iOS 4.2.1 Settings PreferenceBundle for N72 OS Picker
 *
 * Registers N72BootListController (subclass of PSListController) at bundle
 * load time using libobjc runtime APIs so no iOS SDK headers are needed.
 * Reads and writes /kloader/boot.cfg directly:
 *
 *   default=ios|linux
 *   timeout=0..30
 *
 * Deployed as /Library/PreferenceBundles/N72Boot.bundle/N72Boot alongside
 * /Library/PreferenceLoader/Preferences/N72Boot.plist. /kloader/boot.cfg is
 * pre-created owned by mobile:admin (0644) while /kloader stays 0755 root:admin.
 */

typedef unsigned int  uint32_t;
typedef unsigned long size_t;
typedef long          ssize_t;

int     open(const char *, int, ...);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int     fsync(int);
int     close(int);
int     snprintf(char *, size_t, const char *, ...);
int     strcmp(const char *, const char *);

/* XNU / Darwin fcntl.h */
#define O_RDONLY 0x0000
#define O_WRONLY 0x0001
#define O_CREAT  0x0200
#define O_TRUNC  0x0400

#define BOOT_CFG_PATH "/kloader/boot.cfg"

/* Objective-C runtime (libobjc.A.dylib, iOS 4.2.1 8C148) */
typedef void *id;
typedef void *Class;
typedef void *SEL;
typedef void *IMP;

extern Class objc_getClass(const char *name);
extern Class objc_allocateClassPair(Class superclass, const char *name, size_t extraBytes);
extern void  objc_registerClassPair(Class cls);
extern int   class_addMethod(Class cls, SEL name, IMP imp, const char *types);
extern SEL   sel_registerName(const char *str);
extern void  objc_msgSend(void);
extern void *object_getInstanceVariable(id obj, const char *name, void **outValue);
extern void *object_setInstanceVariable(id obj, const char *name, void *value);

typedef id          (*msg_id_0_t)(id, SEL);
typedef id          (*msg_id_1_t)(id, SEL, id);
typedef id          (*msg_id_2_t)(id, SEL, id, id);
typedef id          (*msg_id_cstr_t)(id, SEL, const char *);
typedef id          (*msg_id_int_t)(id, SEL, int);
typedef const char *(*msg_cstr_0_t)(id, SEL);
typedef int         (*msg_int_0_t)(id, SEL);

static SEL s_loadSpecs;
static SEL s_retain;
static SEL s_strWithUTF8;
static SEL s_utf8Str;
static SEL s_numWithInt;
static SEL s_intValue;
static SEL s_propForKey;
static SEL s_bundleWithPath;

/* ---- /kloader/boot.cfg read/write (mirrors picker.c parser) ---- */

static int
strneq(const char *a, const char *b, int n)
{
    int i;
    for (i = 0; i < n; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

static void
parse_cfg_line(const char *p, int n, int *out_def, unsigned *out_to)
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
        *out_def = (vlen >= 5 && strneq(p + vs, "linux", 5)) ? 1 : 0;
    } else if (ke - ks == 7 && strneq(p + ks, "timeout", 7)) {
        unsigned v = 0;
        int any = 0, k;
        for (k = 0; k < vlen; ++k) {
            if (p[vs + k] < '0' || p[vs + k] > '9') break;
            if (v < 1000u) v = v * 10u + (unsigned)(p[vs + k] - '0');
            any = 1;
        }
        if (any) *out_to = v > 30u ? 30u : v;
    }
}

static void
read_boot_cfg(int *out_def, unsigned *out_to)
{
    char buf[512];
    int fd, n, i = 0;

    *out_def = 0;       /* iOS 4.2.1 */
    *out_to  = 5u;      /* 5 seconds */

    fd = open(BOOT_CFG_PATH, O_RDONLY);
    if (fd < 0) return;
    n = (int)read(fd, buf, sizeof(buf));
    close(fd);
    if (n <= 0) return;

    while (i < n) {
        int j = i;
        while (j < n && buf[j] != '\n') ++j;
        parse_cfg_line(buf + i, j - i, out_def, out_to);
        i = j + 1;
    }
}

static void
write_boot_cfg(int def_linux, unsigned timeout_s)
{
    char buf[128];
    int fd, len;

    if (timeout_s > 30u) timeout_s = 30u;
    len = snprintf(buf, sizeof(buf),
                   "# N72 OS Picker settings\n"
                   "default=%s\n"
                   "timeout=%u\n",
                   def_linux ? "linux" : "ios", timeout_s);
    if (len <= 0 || len >= (int)sizeof(buf)) return;

    fd = open(BOOT_CFG_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    (void)write(fd, buf, (size_t)len);
    fsync(fd);
    close(fd);
}

/* ---- N72BootListController methods ---- */

static id
nsstring_from_cstr(const char *s)
{
    return ((msg_id_cstr_t)objc_msgSend)(objc_getClass("NSString"),
                                         s_strWithUTF8, s);
}

static const char *
specifier_key(id spec)
{
    id kobj;
    if (!spec) return 0;
    kobj = ((msg_id_1_t)objc_msgSend)(spec, s_propForKey,
                                      nsstring_from_cstr("key"));
    if (!kobj) return 0;
    return ((msg_cstr_0_t)objc_msgSend)(kobj, s_utf8Str);
}

static id
n72_bundle(id self, SEL _cmd)
{
    (void)self; (void)_cmd;
    /* Dynamic classes created via objc_allocateClassPair live on the heap, so
     * [NSBundle bundleForClass:] cannot resolve them via dladdr(). Return our
     * bundle explicitly so loadSpecifiersFromPlistName:target: finds N72Boot.plist. */
    return ((msg_id_1_t)objc_msgSend)(
        objc_getClass("NSBundle"), s_bundleWithPath,
        nsstring_from_cstr("/Library/PreferenceBundles/N72Boot.bundle"));
}

static id
n72_specifiers(id self, SEL _cmd)
{
    void *specs = 0;
    (void)_cmd;

    object_getInstanceVariable(self, "_specifiers", &specs);
    if (!specs) {
        specs = ((msg_id_2_t)objc_msgSend)(self, s_loadSpecs,
                                           nsstring_from_cstr("N72Boot"),
                                           self);
        if (specs) {
            /* PSListController dealloc releases _specifiers (MRC) */
            ((msg_id_0_t)objc_msgSend)(specs, s_retain);
            object_setInstanceVariable(self, "_specifiers", specs);
        }
    }
    return specs;
}

static id
n72_get_value(id self, SEL _cmd, id spec)
{
    int def_linux = 0;
    unsigned timeout_s = 5u;
    const char *key = specifier_key(spec);
    (void)self; (void)_cmd;

    read_boot_cfg(&def_linux, &timeout_s);
    if (key && strcmp(key, "default") == 0)
        return nsstring_from_cstr(def_linux ? "linux" : "ios");
    if (key && strcmp(key, "timeout") == 0)
        return ((msg_id_int_t)objc_msgSend)(objc_getClass("NSNumber"),
                                            s_numWithInt, (int)timeout_s);
    return 0;
}

static void
n72_set_value(id self, SEL _cmd, id val, id spec)
{
    int def_linux = 0;
    unsigned timeout_s = 5u;
    const char *key = specifier_key(spec);
    (void)self; (void)_cmd;

    if (!key || !val) return;
    read_boot_cfg(&def_linux, &timeout_s);

    if (strcmp(key, "default") == 0) {
        const char *v = ((msg_cstr_0_t)objc_msgSend)(val, s_utf8Str);
        def_linux = (v && strcmp(v, "linux") == 0) ? 1 : 0;
    } else if (strcmp(key, "timeout") == 0) {
        int t = ((msg_int_0_t)objc_msgSend)(val, s_intValue);
        if (t < 0) t = 0;
        if (t > 30) t = 30;
        timeout_s = (unsigned)t;
    } else {
        return;
    }
    write_boot_cfg(def_linux, timeout_s);
}

__attribute__((constructor))
static void
n72_register_controller(void)
{
    Class super_cls, cls;

    if (objc_getClass("N72BootListController"))
        return;
    super_cls = objc_getClass("PSListController");
    if (!super_cls)
        return;

    s_loadSpecs   = sel_registerName("loadSpecifiersFromPlistName:target:");
    s_retain      = sel_registerName("retain");
    s_strWithUTF8 = sel_registerName("stringWithUTF8String:");
    s_utf8Str     = sel_registerName("UTF8String");
    s_numWithInt  = sel_registerName("numberWithInt:");
    s_intValue       = sel_registerName("intValue");
    s_propForKey     = sel_registerName("propertyForKey:");
    s_bundleWithPath = sel_registerName("bundleWithPath:");

    cls = objc_allocateClassPair(super_cls, "N72BootListController", 0);
    if (!cls)
        return;

    class_addMethod(cls, sel_registerName("bundle"),
                    (IMP)n72_bundle, "@@:");
    class_addMethod(cls, sel_registerName("specifiers"),
                    (IMP)n72_specifiers, "@@:");
    class_addMethod(cls, sel_registerName("getBootValue:"),
                    (IMP)n72_get_value, "@@:@");
    class_addMethod(cls, sel_registerName("readPreferenceValue:"),
                    (IMP)n72_get_value, "@@:@");
    class_addMethod(cls, sel_registerName("setBootValue:specifier:"),
                    (IMP)n72_set_value, "v@:@@");
    class_addMethod(cls, sel_registerName("setPreferenceValue:specifier:"),
                    (IMP)n72_set_value, "v@:@@");

    objc_registerClassPair(cls);
}
