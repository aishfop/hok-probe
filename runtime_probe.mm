// runtime_probe.mm — read-only IL2CPP introspection dylib for Honor of Kings iOS.
// Injected at load time into the re-signed IPA. It patches no game code and sends
// no network packets. Its only purpose is to resolve the runtime classes found
// offline in global-metadata.dat and print real field offsets / actor snapshots.
//
// Build (macOS / Xcode command line tools):
//   xcrun --sdk iphoneos clang++ -arch arm64 -miphoneos-version-min=15.0 \
//     -std=c++17 -fobjc-arc -dynamiclib -O2 -fvisibility=hidden \
//     -framework Foundation -Wl,-undefined,dynamic_lookup \
//     -o libCompat.dylib runtime_probe.mm
// The binary is arm64 (not universal). Final signing is done by 全能签 for the whole IPA.

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

static NSMutableString *gLog;
static NSString *gLogPath;
static void *gUnity;

static void AppendLog(NSString *s) {
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendFormat:@"%@\n", s];
    [gLog writeToFile:gLogPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    fprintf(stderr, "[HOK] %s\n", s.UTF8String);
    fflush(stderr);
}
#define LOGF(...) AppendLog([NSString stringWithFormat:__VA_ARGS__])

// ---- IL2CPP exported API -------------------------------------------------
typedef void *(*fn_domain_get)();
typedef void **(*fn_domain_get_assemblies)(void *, size_t *);
typedef void *(*fn_assembly_get_image)(void *);
typedef const char *(*fn_image_get_name)(void *);
typedef void *(*fn_class_from_name)(void *, const char *, const char *);
typedef void *(*fn_class_get_field_from_name)(void *, const char *);
typedef void *(*fn_class_get_fields)(void *, void **);
typedef const char *(*fn_field_get_name)(void *);
typedef int (*fn_field_get_flags)(void *);
typedef size_t (*fn_field_get_offset)(void *);
typedef void *(*fn_field_get_type)(void *);
typedef void *(*fn_class_from_il2cpp_type)(void *);
typedef const char *(*fn_class_get_name)(void *);
typedef const char *(*fn_class_get_namespace)(void *);
typedef void (*fn_field_static_get_value)(void *, void *);
typedef void (*fn_field_get_value_object)(void *, void *, void *);
typedef void *(*fn_class_get_method_from_name)(void *, const char *, int);
typedef void *(*fn_runtime_invoke)(void *, void *, void **, void **);
typedef void *(*fn_thread_attach)(void *);
typedef void *(*fn_object_get_class)(void *);
typedef void *(*fn_object_unbox)(void *);
typedef void *(*fn_class_get_parent)(void *);

static fn_domain_get p_domain_get;
static fn_domain_get_assemblies p_domain_get_assemblies;
static fn_assembly_get_image p_assembly_get_image;
static fn_image_get_name p_image_get_name;
static fn_class_from_name p_class_from_name;
static fn_class_get_field_from_name p_class_get_field_from_name;
static fn_class_get_fields p_class_get_fields;
static fn_field_get_name p_field_get_name;
static fn_field_get_flags p_field_get_flags;
static fn_field_get_offset p_field_get_offset;
static fn_field_get_type p_field_get_type;
static fn_class_from_il2cpp_type p_class_from_il2cpp_type;
static fn_class_get_name p_class_get_name;
static fn_class_get_namespace p_class_get_namespace;
static fn_field_static_get_value p_field_static_get_value;
static fn_class_get_method_from_name p_class_get_method_from_name;
static fn_runtime_invoke p_runtime_invoke;
static fn_thread_attach p_thread_attach;
static fn_object_get_class p_object_get_class;
static fn_object_unbox p_object_unbox;
static fn_class_get_parent p_class_get_parent;

template <typename T>
static bool Bind(T &fn, const char *name) {
    void *p = dlsym(gUnity, name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    fn = reinterpret_cast<T>(p);
    if (!fn) LOGF(@"missing export %s", name);
    return fn != nullptr;
}

static void *GetImage(const char *want) {
    size_t n = 0;
    void **asms = p_domain_get_assemblies(p_domain_get(), &n);
    for (size_t i = 0; i < n; i++) {
        void *img = p_assembly_get_image(asms[i]);
        const char *nm = p_image_get_name(img);
        if (nm && std::strcmp(nm, want) == 0) return img;
    }
    return nullptr;
}

static const char *FieldTypeName(void *field) {
    void *t = p_field_get_type(field);
    if (!t) return "?";
    void *k = p_class_from_il2cpp_type(t);
    if (!k) return "?";
    return p_class_get_name(k);
}

static void DumpFields(void *klass, const char *label) {
    if (!klass) { LOGF(@"%s: class NULL", label); return; }
    void *iter = nullptr;
    int count = 0;
    for (;;) {
        void *f = p_class_get_fields(klass, &iter);
        if (!f) break;
        count++;
        int flags = p_field_get_flags(f);
        size_t off = p_field_get_offset(f);
        LOGF(@"[F] %s.%s flags=0x%x off=0x%zx type=%s", label, p_field_get_name(f), flags, off, FieldTypeName(f));
    }
    LOGF(@"%s declared fields=%d", label, count);
}

static void *ReadObjectField(void *obj, void *field) {
    if (!obj || !field) return nullptr;
    return *reinterpret_cast<void **>(reinterpret_cast<char *>(obj) + p_field_get_offset(field));
}

static bool IsList(void *obj, char *clsName, size_t cap) {
    if (!obj) return false;
    const char *n = p_class_get_name(p_object_get_class(obj));
    if (!n) return false;
    snprintf(clsName, cap, "%s", n);
    return std::strncmp(n, "List`1", 6) == 0 || std::strncmp(n, "List<", 5) == 0;
}

struct ProbeContext {
    void *actorMgr;
    void *actorManagerClass;
    void *actorLinkerClass;
    void *actorMetaClass;
    void *fActorList, *fHeroActors;
    void *fPosition, *fForward, *fObjID, *fTheMeta;
    void *fLogicVisible, *fMeshVisible, *fInCamera, *fSelfPtr;
    void *fCamp, *fConfigId, *fPlayerId, *fRawPlayerId, *fActorType, *fActorSubType;
};

static void LogActor(ProbeContext &c, void *actor, int idx) {
    if (!actor) return;
    // ActorMeta is a C# value type (struct). `theMeta` is embedded inline in
    // ActorLinker at offset 0x548, NOT a pointer field.
    void *meta = c.fTheMeta ? reinterpret_cast<char *>(actor) + p_field_get_offset(c.fTheMeta) : nullptr;
    float x = 0, y = 0, z = 0;
    if (c.fPosition) {
        auto *p = reinterpret_cast<float *>(reinterpret_cast<char *>(actor) + p_field_get_offset(c.fPosition));
        x = p[0]; y = p[1]; z = p[2];
    }
    uint32_t objId = 0;
    if (c.fObjID) objId = *reinterpret_cast<uint32_t *>(reinterpret_cast<char *>(actor) + p_field_get_offset(c.fObjID));
    int camp = -999, configId = -999, actorType = -999, subType = -999;
    uint32_t playerId = 0, rawPlayerId = 0;
    if (meta) {
        if (c.fCamp) camp = *reinterpret_cast<int32_t *>(reinterpret_cast<char *>(meta) + p_field_get_offset(c.fCamp));
        if (c.fConfigId) configId = *reinterpret_cast<int32_t *>(reinterpret_cast<char *>(meta) + p_field_get_offset(c.fConfigId));
        if (c.fPlayerId) playerId = *reinterpret_cast<uint32_t *>(reinterpret_cast<char *>(meta) + p_field_get_offset(c.fPlayerId));
        if (c.fRawPlayerId) rawPlayerId = *reinterpret_cast<uint32_t *>(reinterpret_cast<char *>(meta) + p_field_get_offset(c.fRawPlayerId));
        if (c.fActorType) actorType = *reinterpret_cast<int32_t *>(reinterpret_cast<char *>(meta) + p_field_get_offset(c.fActorType));
        if (c.fActorSubType) subType = *reinterpret_cast<int32_t *>(reinterpret_cast<char *>(meta) + p_field_get_offset(c.fActorSubType));
    }
    bool logicVisible = false, meshVisible = false, inCamera = false;
    if (c.fLogicVisible) logicVisible = *reinterpret_cast<bool *>(reinterpret_cast<char *>(actor) + p_field_get_offset(c.fLogicVisible));
    if (c.fMeshVisible) meshVisible = *reinterpret_cast<bool *>(reinterpret_cast<char *>(actor) + p_field_get_offset(c.fMeshVisible));
    if (c.fInCamera) inCamera = *reinterpret_cast<bool *>(reinterpret_cast<char *>(actor) + p_field_get_offset(c.fInCamera));
    LOGF(@"[A%02d] ptr=%p objID=%u meta=%p camp=%d cfg=%d actorType=%d subType=%d playerId=%u rawPlayerId=%u pos=(%.2f,%.2f,%.2f) logicVis=%d meshVis=%d inCam=%d",
         idx, actor, objId, meta, camp, configId, actorType, subType, playerId, rawPlayerId, x, y, z, logicVisible, meshVisible, inCamera);
}

static ProbeContext gCtx;
static void *gActorMgr;
static void *gBattleField;
static void *gGetHeroCount;
static void *gGetHeroByIndex;
static void *gGetTotalCount;
static void *gGetHostRawId;
static bool gGettersReady = false;
static int gTick = 0;

static const char *ObjClassName(void *obj) {
    if (!obj) return "(null)";
    void *k = p_object_get_class(obj);
    if (!k) return "(no class)";
    const char *n = p_class_get_name(k);
    return n ? n : "(no name)";
}

static bool InvokeInt(void *method, void *instance, void **params, int32_t *out, void **excOut) {
    void *exc = nullptr;
    void *ret = p_runtime_invoke(method, instance, params, &exc);
    if (excOut) *excOut = exc;
    if (!ret || exc) return false;
    void *raw = p_object_unbox(ret);
    if (!raw) return false;
    *out = *reinterpret_cast<int32_t *>(raw);
    return true;
}

// BattleSysMgr's static fields are zero-argument Func<T> delegates (type name
// printed as Func`1). Reading the static field yields the delegate object, not
// the service. Invoking System.Func<T>.Invoke on that delegate runs the game's
// own getter and returns the real manager object.
static void *InvokeZeroArgDelegate(void *del, const char *label) {
    if (!del) { LOGF(@"%s delegate is null", label); return nullptr; }
    void *dcls = p_object_get_class(del);
    const char *dn = p_class_get_name(dcls);
    LOGF(@"%s delegate=%p class=%s", label, del, dn ? dn : "(null)");
    void *inv = p_class_get_method_from_name(dcls, "Invoke", 0);
    if (!inv) {
        void *k = dcls;
        for (int depth = 0; k && depth < 4 && !inv; depth++) {
            inv = p_class_get_method_from_name(k, "Invoke", 0);
            LOGF(@"  lookup Invoke(%s) depth=%d -> %p", p_class_get_name(k), depth, inv);
            k = p_class_get_parent(k);
        }
    }
    if (!inv) { LOGF(@"%s: Invoke method not found", label); return nullptr; }
    void *exc = nullptr;
    void *ret = p_runtime_invoke(inv, del, nullptr, &exc);
    LOGF(@"%s Invoke -> %p exc=%p excClass=%s resultClass=%s", label, ret, exc,
         exc ? ObjClassName(exc) : "nil", ret ? ObjClassName(ret) : "nil");
    if (exc) return nullptr;
    return ret;
}

static void ProbeTick();

static void ScheduleNextTick() {
    if (gTick < 180) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ ProbeTick(); });
    } else {
        LOGF(@"=== probe polling finished (180 ticks / ~15 min) ===");
    }
}

static void ProbeTick() {
    int tick = gTick++;
    @try {
        if (!gGettersReady) { LOGF(@"[tick %d] getters not ready", tick); ScheduleNextTick(); return; }
        if (!gActorMgr) {
            void *del = nullptr;
            p_field_static_get_value(gBattleField, &del);
            void *m = InvokeZeroArgDelegate(del, "BattleSysMgr.ActorManager");
            if (m) {
                const char *cn = ObjClassName(m);
                LOGF(@"[tick %d] ActorManager candidate=%p class=%s", tick, m, cn);
                if (std::strcmp(cn, "ActorManager") == 0) gActorMgr = m;
            }
            if (!gActorMgr) { LOGF(@"[tick %d] ActorManager not available yet", tick); ScheduleNextTick(); return; }
            gCtx.actorMgr = gActorMgr;
            LOGF(@"[tick %d] using ActorManager=%p", tick, gActorMgr);
        }
        void *exc = nullptr;
        int32_t heroCount = -1;
        bool ok = InvokeInt(gGetHeroCount, gActorMgr, nullptr, &heroCount, &exc);
        LOGF(@"[tick %d] GetHeroActorCount ok=%d count=%d exc=%p excClass=%s", tick, ok, heroCount, exc,
             exc ? ObjClassName(exc) : "nil");
        if (!ok) { ScheduleNextTick(); return; }
        if (gGetTotalCount) {
            int32_t total = -1; void *exc2 = nullptr;
            bool ok2 = InvokeInt(gGetTotalCount, gActorMgr, nullptr, &total, &exc2);
            LOGF(@"[tick %d] GetActorTotalCount ok=%d count=%d exc=%p excClass=%s", tick, ok2, total, exc2,
                 exc2 ? ObjClassName(exc2) : "nil");
        }
        if (gGetHostRawId) {
            int32_t hostId = -1; void *exc3 = nullptr;
            bool ok3 = InvokeInt(gGetHostRawId, gActorMgr, nullptr, &hostId, &exc3);
            LOGF(@"[tick %d] GetRawHostPlayerActorId ok=%d id=%d exc=%p excClass=%s", tick, ok3, hostId, exc3,
                 exc3 ? ObjClassName(exc3) : "nil");
        }
        if (heroCount > 0) {
            for (int i = 0; i < heroCount && i < 64; i++) {
                int32_t index = i;
                void *params[1] = { &index };
                void *e = nullptr;
                void *actor = p_runtime_invoke(gGetHeroByIndex, gActorMgr, params, &e);
                LOGF(@"[tick %d] GetHeroActorByIndex(%d) -> %p exc=%p excClass=%s actorClass=%s", tick, i, actor, e,
                     e ? ObjClassName(e) : "nil", (actor && !e) ? ObjClassName(actor) : "nil");
                if (actor && !e) LogActor(gCtx, actor, i);
            }
        }
    } @catch (NSException *e) {
        LOGF(@"ProbeTick exception %@ %@", e.name, e.reason);
    }
    ScheduleNextTick();
}

static void RunProbe() {
    gLogPath = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"hok_probe.log"];
    LOGF(@"=== HOK runtime probe start %@ ===", [NSDate date]);

    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath] stringByAppendingPathComponent:@"UnityFramework.framework/UnityFramework"];
    gUnity = dlopen(fw.UTF8String, RTLD_LAZY | RTLD_NOLOAD);
    if (!gUnity) gUnity = dlopen(fw.UTF8String, RTLD_LAZY);
    LOGF(@"UnityFramework handle=%p path=%@", gUnity, fw);
    if (!gUnity) return;

    if (!Bind(p_domain_get, "il2cpp_domain_get")) return;
    Bind(p_domain_get_assemblies, "il2cpp_domain_get_assemblies");
    Bind(p_assembly_get_image, "il2cpp_assembly_get_image");
    Bind(p_image_get_name, "il2cpp_image_get_name");
    Bind(p_class_from_name, "il2cpp_class_from_name");
    Bind(p_class_get_field_from_name, "il2cpp_class_get_field_from_name");
    Bind(p_class_get_fields, "il2cpp_class_get_fields");
    Bind(p_field_get_name, "il2cpp_field_get_name");
    Bind(p_field_get_flags, "il2cpp_field_get_flags");
    Bind(p_field_get_offset, "il2cpp_field_get_offset");
    Bind(p_field_get_type, "il2cpp_field_get_type");
    Bind(p_class_from_il2cpp_type, "il2cpp_class_from_il2cpp_type");
    Bind(p_class_get_name, "il2cpp_class_get_name");
    Bind(p_class_get_namespace, "il2cpp_class_get_namespace");
    Bind(p_field_static_get_value, "il2cpp_field_static_get_value");
    Bind(p_class_get_method_from_name, "il2cpp_class_get_method_from_name");
    Bind(p_runtime_invoke, "il2cpp_runtime_invoke");
    Bind(p_thread_attach, "il2cpp_thread_attach");
    Bind(p_object_get_class, "il2cpp_object_get_class");
    Bind(p_object_unbox, "il2cpp_object_unbox");
    Bind(p_class_get_parent, "il2cpp_class_get_parent");

    void *base = GetImage("Scripts.Base.dll");
    void *core = GetImage("Scripts.GameCore.dll");
    LOGF(@"images base=%p core=%p", base, core);
    if (!base || !core) { LOGF(@"game assemblies not found"); return; }

    p_thread_attach(p_domain_get());

    void *battle = p_class_from_name(base, "", "BattleSysMgr");
    void *amClass = p_class_from_name(core, "Assets.Scripts.GameLogic", "ActorManager");
    void *linkerClass = p_class_from_name(core, "Assets.Scripts.GameLogic", "ActorLinker");
    // ActorMeta lives in Scripts.Base.dll (type index 36269), not GameCore.
    void *metaClass = p_class_from_name(base, "Assets.Scripts.GameLogic.DataCenter", "ActorMeta");
    LOGF(@"classes BattleSysMgr=%p ActorManager=%p ActorLinker=%p ActorMeta=%p", battle, amClass, linkerClass, metaClass);

    DumpFields(battle, "BattleSysMgr");
    DumpFields(amClass, "ActorManager");
    DumpFields(metaClass, "ActorMeta");

    void *fAM = p_class_get_field_from_name(battle, "ActorManager");
    if (fAM) {
        int flags = p_field_get_flags(fAM);
        size_t off = p_field_get_offset(fAM);
        LOGF(@"BattleSysMgr.ActorManager flags=0x%x off=0x%zx type=%s", flags, off, FieldTypeName(fAM));
    }

    ProbeContext c{};
    c.actorManagerClass = amClass; c.actorLinkerClass = linkerClass; c.actorMetaClass = metaClass;
#define GF(v, cls, name) v = p_class_get_field_from_name(cls, name); if (v) LOGF(@"  %s off=0x%zx flags=0x%x type=%s", name, p_field_get_offset(v), p_field_get_flags(v), FieldTypeName(v))
    GF(c.fActorList, amClass, "actorList");
    GF(c.fHeroActors, amClass, "HeroActors");
    GF(c.fPosition, linkerClass, "position");
    GF(c.fForward, linkerClass, "forward");
    GF(c.fObjID, linkerClass, "ObjID");
    GF(c.fTheMeta, linkerClass, "theMeta");
    GF(c.fLogicVisible, linkerClass, "_logicVisible");
    GF(c.fMeshVisible, linkerClass, "_meshVisible");
    GF(c.fInCamera, linkerClass, "_inCamera");
    GF(c.fCamp, metaClass, "ActorCamp");
    GF(c.fConfigId, metaClass, "ConfigId");
    GF(c.fPlayerId, metaClass, "PlayerId");
    GF(c.fRawPlayerId, metaClass, "RawPlayerId");
    GF(c.fActorType, metaClass, "ActorType");
    GF(c.fActorSubType, metaClass, "ActorSubType");
#undef GF

    // BattleSysMgr.ActorManager is a Func<T> delegate; ProbeTick invokes the
    // delegate to obtain the real manager. The manager exposes int-indexed
    // getters that return ActorLinker objects, avoiding custom collection
    // layouts entirely.
    gCtx = c;
    gBattleField = fAM;
    gGetHeroCount = p_class_get_method_from_name(amClass, "GetHeroActorCount", 0);
    gGetHeroByIndex = p_class_get_method_from_name(amClass, "GetHeroActorByIndex", 1);
    gGetTotalCount = p_class_get_method_from_name(amClass, "GetActorTotalCount", 0);
    gGetHostRawId = p_class_get_method_from_name(amClass, "GetRawHostPlayerActorId", 0);
    LOGF(@"getters heroCount=%p heroByIndex=%p totalCount=%p hostRawId=%p",
         gGetHeroCount, gGetHeroByIndex, gGetTotalCount, gGetHostRawId);
    if (!gGetHeroCount || !gGetHeroByIndex) { LOGF(@"required getters missing; stopping"); return; }
    gGettersReady = true;

    // Dump ActorLinker's own declared fields once, then start the safe polling loop.
    void *k = linkerClass;
    int depth = 0;
    while (k && depth < 1) {
        LOGF(@"ActorLinker parent[%d] class=%s", depth, p_class_get_name(k));
        DumpFields(k, "ActorLinker.self");
        k = p_class_get_parent(k); depth++;
    }
    ProbeTick();
}

__attribute__((constructor))
static void HOKProbeInit() {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @try { RunProbe(); } @catch (NSException *e) { LOGF(@"EXCEPTION %@ %@", e.name, e.reason); }
    });
}
