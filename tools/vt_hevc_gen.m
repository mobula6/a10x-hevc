//
//  SPDX-License-Identifier: MIT
//
//  vt_hevc_gen.m
//  CineMonitor P2 — host-only macOS VideoToolbox HEVC sample generator & (same-host) repeatability decoder.
//
//  Pure video, offline, no audio API, no playback/sound, no GUI, no device/network access.
//  Uses host macOS VideoToolbox (Apple M1 here) ONLY as a reference/benchmark tool:
//    - DOES NOT prove anything about A10X / AppleD5500 hardware or iOS 10.3.3.
//    - Generated streams are normal compliant HEVC Main 8-bit 4:2:0 Annex B streams
//      with synthetic moving test patterns (30 fps / 60 fps, 1 second each).
//    - Decoded reference frames are hashed as 420v NV12 active-pixel rows (SHA-256).
//
//  Build (host):
//    clang -fobjc-arc -O2 -Wall -Wextra \
//      -framework Foundation -framework VideoToolbox -framework CoreMedia -framework CoreVideo \
//      tools/vt_hevc_gen.m -o /tmp/cine_hevc_p2/vt_hevc_gen
//
//  Usage:
//    vt_hevc_gen gen --out <file.h265> --width 1920 --height 1080 --fps 30 --frames 30 [--bitrate 8000000]
//    vt_hevc_gen decode --in <file.h265> [--name <label>] [--out-json <json-path>]
//
//  Outputs JSON (sorted keys) to stdout (gen) or to --out-json / stdout (decode).
//  Exit codes: 0 = OK, 2 = args, 3 = VideoToolbox encode session/encode failure,
//              4 = decode session/decode failure, 5 = file I/O failure.
//

#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static NSString *vt_status_str(OSStatus st)
{
    uint32_t v = (uint32_t)st;
    char cc[5] = { (char)((v >> 24) & 0xff), (char)((v >> 16) & 0xff), (char)((v >> 8) & 0xff), (char)(v & 0xff), 0 };
    BOOL printable = YES;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)cc[i];
        if (c < 0x20 || c > 0x7e) { printable = NO; break; }
    }
    if (printable) return [NSString stringWithFormat:@"%d (0x%08x '%s')", (int)st, v, cc];
    return [NSString stringWithFormat:@"%d (0x%08x)", (int)st, v];
}

static NSString *sha256_nsdata(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *s = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", digest[i]];
    return s;
}

static void print_json(id obj)
{
    NSError *err = nil;
    NSData *d = [NSJSONSerialization dataWithJSONObject:obj
                                                options:(NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys)
                                                  error:&err];
    if (!d) {
        fprintf(stderr, "ERROR: JSON serialization failed: %s\n", err.localizedDescription.UTF8String);
        return;
    }
    fwrite(d.bytes, 1, d.length, stdout);
    fputc('\n', stdout);
}

// ============================================================================
// Encoder
// ============================================================================

@interface VTSampleEncoder : NSObject {
@public
    FILE *outFile;
    int width;
    int height;
    int fps;
    int framesRequested;
    int64_t bitrate;
    int64_t auCount;
    int64_t nalCount;
    BOOL wroteParamSets;
    BOOL failed;
    NSString *errorMsg;
}
@end

@implementation VTSampleEncoder
@end

static void vt_enc_output_cb(void *outputCallbackRefCon,
                             void *sourceFrameRefCon,
                             OSStatus status,
                             VTEncodeInfoFlags infoFlags,
                             CMSampleBufferRef sampleBuffer)
{
    (void)sourceFrameRefCon;
    (void)infoFlags;
    VTSampleEncoder *enc = (__bridge VTSampleEncoder *)outputCallbackRefCon;
    if (!enc) return;
    if (status != noErr) {
        enc->failed = YES;
        enc->errorMsg = [NSString stringWithFormat:@"VT encode callback status: %@", vt_status_str(status)];
        return;
    }
    if (!sampleBuffer) return;

    CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
    int nalHeaderLen = 4;
    if (fmt) {
        size_t count = 0;
        const uint8_t *p = NULL;
        size_t s = 0;
        int hlen = 4;
        OSStatus ps = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(fmt, 0, &p, &s, &count, &hlen);
        if (ps == noErr) {
            if (hlen > 0) nalHeaderLen = hlen;
            if (!enc->wroteParamSets && count > 0) {
                enc->wroteParamSets = YES;
                for (size_t i = 0; i < count; i++) {
                    const uint8_t *pp = NULL;
                    size_t ss = 0;
                    size_t cc = 0;
                    int hh = 0;
                    if (CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(fmt, i, &pp, &ss, &cc, &hh) == noErr && pp && ss > 0) {
                        const uint8_t sc[4] = {0, 0, 0, 1};
                        fwrite(sc, 1, 4, enc->outFile);
                        fwrite(pp, 1, ss, enc->outFile);
                        enc->nalCount++;
                    }
                }
            }
        }
    }

    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sampleBuffer);
    if (!block) return;
    size_t total = 0;
    char *data = NULL;
    if (CMBlockBufferGetDataPointer(block, 0, NULL, &total, &data) != kCMBlockBufferNoErr || !data) return;

    size_t off = 0;
    int nalsInAu = 0;
    while (off + (size_t)nalHeaderLen <= total) {
        uint32_t len = 0;
        for (int i = 0; i < nalHeaderLen; i++) len = (len << 8) | (uint8_t)data[off + i];
        off += (size_t)nalHeaderLen;
        if (len == 0 || off + len > total) break;
        const uint8_t sc[4] = {0, 0, 0, 1};
        fwrite(sc, 1, 4, enc->outFile);
        fwrite(data + off, 1, len, enc->outFile);
        off += len;
        enc->nalCount++;
        nalsInAu++;
    }
    if (nalsInAu > 0) enc->auCount++;
}

static CVPixelBufferRef vt_make_pattern_frame(int w, int h, int idx)
{
    CVPixelBufferRef pb = NULL;
    NSDictionary *attrs = @{
        (id)kCVPixelBufferIOSurfacePropertiesKey: @{},
        (id)kCVPixelBufferMetalCompatibilityKey: @YES
    };
    CVReturn r = CVPixelBufferCreate(kCFAllocatorDefault, (size_t)w, (size_t)h,
                                     kCVPixelFormatType_32BGRA,
                                     (__bridge CFDictionaryRef)attrs, &pb);
    if (r != kCVReturnSuccess || !pb) return NULL;
    CVPixelBufferLockBaseAddress(pb, 0);
    uint8_t *base = CVPixelBufferGetBaseAddress(pb);
    size_t bpr = CVPixelBufferGetBytesPerRow(pb);
    int barW = w / 8;
    if (barW < 1) barW = 1;
    for (int y = 0; y < h; y++) {
        uint8_t *row = base + (size_t)y * bpr;
        uint8_t gy = (uint8_t)((h > 1) ? (y * 255 / (h - 1)) : 0);
        for (int x = 0; x < w; x++) {
            int bar = (x / barW) & 7;
            uint8_t bx = (uint8_t)((w > 1) ? (x * 255 / (w - 1)) : 0);
            int moving = (((x + idx * 24) % w) < (w / 16 + 4)) ? 1 : 0;
            uint8_t R = (uint8_t)(bar == 0 ? 235 : (bar * 32 + 16 + ((idx * 3) % 64)));
            uint8_t G = (uint8_t)(bar == 1 ? 235 : gy);
            uint8_t B = (uint8_t)(bar == 2 ? 235 : bx);
            if (y < h / 12) {
                R = (uint8_t)((idx * 17) & 0xFF);
                G = (uint8_t)((idx * 29) & 0xFF);
                B = (uint8_t)((idx * 43) & 0xFF);
            }
            if (moving) {
                R = (uint8_t)(R ^ 0x7F);
                G = (uint8_t)(G ^ 0x7F);
                B = (uint8_t)(B ^ 0x7F);
            }
            row[x * 4 + 0] = B;
            row[x * 4 + 1] = G;
            row[x * 4 + 2] = R;
            row[x * 4 + 3] = 255;
        }
    }
    CVPixelBufferUnlockBaseAddress(pb, 0);
    return pb;
}

static int run_gen(NSString *outPath, int w, int h, int fps, int frames, int64_t bitrate)
{
    NSString *clean = outPath.stringByStandardizingPath;
    VTSampleEncoder *enc = [[VTSampleEncoder alloc] init];
    enc->outFile = fopen(clean.fileSystemRepresentation, "wb");
    if (!enc->outFile) {
        fprintf(stderr, "ERROR: cannot open output file: %s\n", clean.UTF8String);
        return 5;
    }
    enc->width = w;
    enc->height = h;
    enc->fps = fps;
    enc->framesRequested = frames;
    enc->bitrate = bitrate;

    VTCompressionSessionRef session = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault, w, h, kCMVideoCodecType_HEVC,
                                             NULL, NULL, kCFAllocatorDefault,
                                             vt_enc_output_cb, (__bridge void *)enc, &session);
    if (st != noErr || !session) {
        fprintf(stderr, "ERROR: VTCompressionSessionCreate(HEVC %dx%d) failed: %s\n", w, h, vt_status_str(st).UTF8String);
        fclose(enc->outFile);
        return 3;
    }

    CFTypeRef prof = (CFTypeRef)kVTProfileLevel_HEVC_Main_AutoLevel;
    struct { CFStringRef key; CFTypeRef val; const char *name; } props[] = {
        { kVTCompressionPropertyKey_RealTime, kCFBooleanFalse, "RealTime" },
        { kVTCompressionPropertyKey_ProfileLevel, prof, "ProfileLevel" },
        { kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse, "AllowFrameReordering" },
        { kVTCompressionPropertyKey_MaxKeyFrameInterval, (__bridge CFTypeRef)@(fps), "MaxKeyFrameInterval" },
        { kVTCompressionPropertyKey_ExpectedFrameRate, (__bridge CFTypeRef)@(fps), "ExpectedFrameRate" },
        { kVTCompressionPropertyKey_AverageBitRate, (__bridge CFTypeRef)@(bitrate), "AverageBitRate" },
    };
    for (size_t i = 0; i < sizeof(props) / sizeof(props[0]); i++) {
        OSStatus ps = VTSessionSetProperty(session, props[i].key, props[i].val);
        if (ps != noErr) {
            fprintf(stderr, "WARN: VTSessionSetProperty(%s) status: %s\n", props[i].name, vt_status_str(ps).UTF8String);
        }
    }

    for (int i = 0; i < frames; i++) {
        CVPixelBufferRef pb = vt_make_pattern_frame(w, h, i);
        if (!pb) {
            fprintf(stderr, "ERROR: CVPixelBufferCreate failed at frame %d\n", i);
            enc->failed = YES;
            enc->errorMsg = @"CVPixelBufferCreate failed";
            break;
        }
        CMTime pts = CMTimeMake(i, fps);
        CMTime dur = CMTimeMake(1, fps);
        NSDictionary *frameProps = (i == 0)
            ? @{ (id)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES }
            : nil;
        st = VTCompressionSessionEncodeFrame(session, pb, pts, dur,
                                             (__bridge CFDictionaryRef)frameProps, NULL, NULL);
        CVPixelBufferRelease(pb);
        if (st != noErr) {
            fprintf(stderr, "ERROR: VTCompressionSessionEncodeFrame frame %d failed: %s\n", i, vt_status_str(st).UTF8String);
            enc->failed = YES;
            enc->errorMsg = [NSString stringWithFormat:@"VTCompressionSessionEncodeFrame frame %d failed: %@", i, vt_status_str(st)];
            break;
        }
    }
    if (!enc->failed) {
        st = VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
        if (st != noErr) {
            enc->failed = YES;
            enc->errorMsg = [NSString stringWithFormat:@"VTCompressionSessionCompleteFrames failed: %@", vt_status_str(st)];
        }
    }
    VTCompressionSessionInvalidate(session);
    CFRelease(session);

    fflush(enc->outFile);
    long written = ftell(enc->outFile);
    fclose(enc->outFile);

    if (enc->failed || enc->auCount <= 0 || enc->nalCount <= 0 || written <= 0) {
        NSString *msg = enc->errorMsg ?: @"no frames encoded";
        fprintf(stderr, "ERROR: HEVC encode failed: %s\n", msg.UTF8String);
        remove(clean.fileSystemRepresentation);
        return 3;
    }

    NSData *fileData = [NSData dataWithContentsOfFile:clean];
    NSDictionary *result = @{
        @"tool": @"tools/vt_hevc_gen.m",
        @"mode": @"gen",
        @"out": clean,
        @"codec": @"HEVC (kCMVideoCodecType_HEVC)",
        @"profile_requested": @"HEVC Main AutoLevel, 8-bit 4:2:0, AllowFrameReordering=false",
        @"width": @(w),
        @"height": @(h),
        @"fps": @(fps),
        @"frames_requested": @(frames),
        @"frames_encoded": @(enc->auCount),
        @"nal_count": @(enc->nalCount),
        @"bitrate_bps": @(bitrate),
        @"bytes": @(fileData.length),
        @"sha256": sha256_nsdata(fileData),
        @"note": @"Host macOS VideoToolbox synthetic video sample; no audio; not D5500 hardware decode evidence."
    };
    print_json(result);
    return 0;
}

// ============================================================================
// Annex-B parsing / AU split / Decoder
// ============================================================================

static NSArray<NSData *> *split_annexb(NSData *data)
{
    NSMutableArray<NSData *> *nals = [NSMutableArray array];
    const uint8_t *b = (const uint8_t *)data.bytes;
    size_t n = data.length;
    size_t i = 0;
    while (i + 3 <= n) {
        if (b[i] == 0 && b[i + 1] == 0 && b[i + 2] == 1) {
            size_t sc = (i > 0 && b[i - 1] == 0) ? i - 1 : i;
            size_t ns = i + 3;
            // find next start code
            size_t j = ns;
            size_t nextSc = n;
            while (j + 3 <= n) {
                if (b[j] == 0 && b[j + 1] == 0 && b[j + 2] == 1) {
                    nextSc = (j > 0 && b[j - 1] == 0) ? j - 1 : j;
                    break;
                }
                j++;
            }
            size_t end = nextSc;
            while (end > ns && b[end - 1] == 0) end--;
            if (end > ns) [nals addObject:[NSData dataWithBytes:(b + ns) length:(end - ns)]];
            (void)sc;
            i = (nextSc < n) ? nextSc : n;
            if (nextSc < n && b[nextSc] == 0 && nextSc + 1 < n && b[nextSc + 1] == 0 && nextSc + 2 < n && b[nextSc + 2] == 1) {
                i = nextSc + 1; // step past extra leading zero of a 4-byte start code
            }
        } else {
            i++;
        }
    }
    return nals;
}

static uint8_t nal_type_of(NSData *nal)
{
    const uint8_t *p = (const uint8_t *)nal.bytes;
    if (nal.length < 1) return 0xFF;
    return (uint8_t)((p[0] >> 1) & 0x3F);
}

static int nal_first_slice_flag(NSData *nal)
{
    const uint8_t *p = (const uint8_t *)nal.bytes;
    size_t n = nal.length;
    if (n < 3) return -1;
    // first RBSP byte after 2-byte NAL header, removing emulation prevention if needed
    uint8_t out[2] = {0, 0};
    int outn = 0;
    int zeros = 0;
    for (size_t i = 2; i < n && outn < 1; i++) {
        uint8_t c = p[i];
        if (zeros >= 2 && c == 3) { zeros = 0; continue; }
        out[outn++] = c;
        zeros = (c == 0) ? (zeros + 1) : 0;
    }
    if (outn < 1) return -1;
    return (out[0] >> 7) & 1;
}

static BOOL is_vcl(uint8_t t) { return t <= 31; }

static NSArray<NSArray<NSData *> *> *split_access_units(NSArray<NSData *> *nals)
{
    NSMutableArray<NSArray<NSData *> *> *aus = [NSMutableArray array];
    NSMutableArray<NSData *> *cur = [NSMutableArray array];
    BOOL curHasVcl = NO;
    for (NSData *nal in nals) {
        uint8_t t = nal_type_of(nal);
        if (is_vcl(t)) {
            int fs = nal_first_slice_flag(nal);
            if (curHasVcl && fs == 1) {
                if (cur.count > 0) [aus addObject:[cur copy]];
                [cur removeAllObjects];
                curHasVcl = NO;
            }
            [cur addObject:nal];
            curHasVcl = YES;
        } else {
            if (curHasVcl && (t == 35 || t == 32 || t == 33 || t == 34 || t == 39)) {
                if (cur.count > 0) [aus addObject:[cur copy]];
                [cur removeAllObjects];
                curHasVcl = NO;
            }
            [cur addObject:nal];
        }
    }
    if (cur.count > 0) [aus addObject:[cur copy]];
    return aus;
}

@interface VTDecodeCollector : NSObject {
@public
    NSMutableArray *frames;
    NSMutableArray *errors;
}
@end
@implementation VTDecodeCollector
- (instancetype)init {
    self = [super init];
    if (self) { frames = [NSMutableArray array]; errors = [NSMutableArray array]; }
    return self;
}
@end

static void vt_dec_output_cb(void *decompressionOutputRefCon,
                             void *sourceFrameRefCon,
                             OSStatus status,
                             VTDecodeInfoFlags infoFlags,
                             CVImageBufferRef imageBuffer,
                             CMTime presentationTimeStamp,
                             CMTime presentationDuration)
{
    (void)sourceFrameRefCon;
    (void)infoFlags;
    (void)presentationDuration;
    @autoreleasepool {
        VTDecodeCollector *col = (__bridge VTDecodeCollector *)decompressionOutputRefCon;
        if (!col) return;
        if (status != noErr || !imageBuffer) {
            @synchronized (col->errors) {
                [col->errors addObject:[NSString stringWithFormat:@"decode callback status=%@ imageBuffer=%d",
                                        vt_status_str(status), imageBuffer ? 1 : 0]];
            }
            return;
        }
        CVPixelBufferRef pb = (CVPixelBufferRef)imageBuffer;
        CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
        size_t w0 = CVPixelBufferGetWidthOfPlane(pb, 0);
        size_t h0 = CVPixelBufferGetHeightOfPlane(pb, 0);
        size_t bpr0 = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
        const uint8_t *p0 = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
        size_t w1 = CVPixelBufferGetWidthOfPlane(pb, 1);
        size_t h1 = CVPixelBufferGetHeightOfPlane(pb, 1);
        size_t bpr1 = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
        const uint8_t *p1 = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
        size_t a0 = (w0 <= bpr0) ? w0 : bpr0;
        size_t a1 = (w1 * 2 <= bpr1) ? (w1 * 2) : w1;
        if (a1 > bpr1) a1 = bpr1;

        CC_SHA256_CTX ctxY, ctxUV, ctxAll;
        CC_SHA256_Init(&ctxY);
        CC_SHA256_Init(&ctxUV);
        CC_SHA256_Init(&ctxAll);
        if (p0) {
            for (size_t y = 0; y < h0; y++) {
                CC_SHA256_Update(&ctxY, p0 + y * bpr0, (CC_LONG)a0);
                CC_SHA256_Update(&ctxAll, p0 + y * bpr0, (CC_LONG)a0);
            }
        }
        if (p1) {
            for (size_t y = 0; y < h1; y++) {
                CC_SHA256_Update(&ctxUV, p1 + y * bpr1, (CC_LONG)a1);
                CC_SHA256_Update(&ctxAll, p1 + y * bpr1, (CC_LONG)a1);
            }
        }
        unsigned char dY[32], dUV[32], dAll[32];
        CC_SHA256_Final(dY, &ctxY);
        CC_SHA256_Final(dUV, &ctxUV);
        CC_SHA256_Final(dAll, &ctxAll);
        NSMutableString *sY = [NSMutableString stringWithCapacity:64];
        NSMutableString *sUV = [NSMutableString stringWithCapacity:64];
        NSMutableString *sAll = [NSMutableString stringWithCapacity:64];
        for (int i = 0; i < 32; i++) {
            [sY appendFormat:@"%02x", dY[i]];
            [sUV appendFormat:@"%02x", dUV[i]];
            [sAll appendFormat:@"%02x", dAll[i]];
        }
        CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);

        double ptsSec = (presentationTimeStamp.timescale > 0)
            ? ((double)presentationTimeStamp.value / (double)presentationTimeStamp.timescale) : -1.0;
        NSDictionary *entry = @{
            @"pts": @(ptsSec),
            @"width": @(w0),
            @"height": @(h0),
            @"plane_width": @[ @(w0), @(w1) ],
            @"plane_height": @[ @(h0), @(h1) ],
            @"bytes_per_row": @[ @(bpr0), @(bpr1) ],
            @"active_bytes_per_row": @[ @(a0), @(a1) ],
            @"sha256_y": sY,
            @"sha256_uv": sUV,
            @"sha256_nv12": sAll
        };
        @synchronized (col->frames) {
            [col->frames addObject:entry];
        }
    }
}

static int run_decode(NSString *inPath, NSString *name, NSString *outJsonPath)
{
    NSData *data = [NSData dataWithContentsOfFile:inPath.stringByStandardizingPath];
    if (!data || data.length == 0) {
        fprintf(stderr, "ERROR: cannot read input: %s\n", inPath.UTF8String);
        return 5;
    }
    NSArray<NSData *> *nals = split_annexb(data);
    if (nals.count == 0) {
        fprintf(stderr, "ERROR: no Annex-B NAL units parsed from %s\n", inPath.UTF8String);
        return 4;
    }

    NSMutableArray<NSData *> *ps = [NSMutableArray array]; // VPS, SPS, PPS (unique, order of appearance)
    for (NSData *nal in nals) {
        uint8_t t = nal_type_of(nal);
        if (t == 32 || t == 33 || t == 34) {
            BOOL dup = NO;
            for (NSData *e in ps) if ([e isEqualToData:nal]) { dup = YES; break; }
            if (!dup) [ps addObject:nal];
        }
    }
    if (ps.count < 3) {
        fprintf(stderr, "ERROR: missing VPS/SPS/PPS in %s (found %lu param sets)\n", inPath.UTF8String, (unsigned long)ps.count);
        return 4;
    }

    const uint8_t **cPtrs = (const uint8_t **)malloc(sizeof(uint8_t *) * ps.count);
    size_t *cSizes = (size_t *)malloc(sizeof(size_t) * ps.count);
    if (!cPtrs || !cSizes) {
        free(cPtrs); free(cSizes);
        fprintf(stderr, "ERROR: out of memory\n");
        return 4;
    }
    for (NSUInteger i = 0; i < ps.count; i++) { cPtrs[i] = (const uint8_t *)ps[i].bytes; cSizes[i] = ps[i].length; }
    CMFormatDescriptionRef fmt = NULL;
    OSStatus st = CMVideoFormatDescriptionCreateFromHEVCParameterSets(kCFAllocatorDefault, ps.count, cPtrs, cSizes, 4, NULL, &fmt);
    free(cPtrs);
    free(cSizes);
    if (st != noErr || !fmt) {
        fprintf(stderr, "ERROR: CMVideoFormatDescriptionCreateFromHEVCParameterSets failed: %s\n", vt_status_str(st).UTF8String);
        return 4;
    }

    NSArray<NSArray<NSData *> *> *aus = split_access_units(nals);
    NSDictionary *destAttrs = @{
        (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        (id)kCVPixelBufferMetalCompatibilityKey: @YES,
        (id)kCVPixelBufferIOSurfacePropertiesKey: @{}
    };
    VTDecodeCollector *col = [[VTDecodeCollector alloc] init];
    VTDecompressionOutputCallbackRecord rec;
    rec.decompressionOutputCallback = vt_dec_output_cb;
    rec.decompressionOutputRefCon = (__bridge void *)col;
    VTDecompressionSessionRef dsession = NULL;
    st = VTDecompressionSessionCreate(kCFAllocatorDefault, fmt, NULL,
                                      (__bridge CFDictionaryRef)destAttrs, &rec, &dsession);
    if (st != noErr || !dsession) {
        fprintf(stderr, "ERROR: VTDecompressionSessionCreate failed: %s\n", vt_status_str(st).UTF8String);
        CFRelease(fmt);
        return 4;
    }
    VTSessionSetProperty(dsession, kVTDecompressionPropertyKey_RealTime, kCFBooleanFalse);

    int auIndex = 0;
    for (NSArray<NSData *> *au in aus) {
        size_t total = 0;
        for (NSData *nal in au) total += 4 + nal.length;
        NSMutableData *avcc = [NSMutableData dataWithLength:total];
        uint8_t *dst = (uint8_t *)avcc.mutableBytes;
        size_t off = 0;
        for (NSData *nal in au) {
            uint32_t len = (uint32_t)nal.length;
            dst[off + 0] = (uint8_t)(len >> 24); dst[off + 1] = (uint8_t)(len >> 16);
            dst[off + 2] = (uint8_t)(len >> 8);  dst[off + 3] = (uint8_t)len;
            memcpy(dst + off + 4, nal.bytes, nal.length);
            off += 4 + nal.length;
        }
        CMBlockBufferRef bbuf = NULL;
        st = CMBlockBufferCreateWithMemoryBlock(kCFAllocatorDefault, NULL, total, kCFAllocatorDefault, NULL, 0, total,
                                                kCMBlockBufferAssureMemoryNowFlag, &bbuf);
        if (st != noErr || !bbuf) {
            fprintf(stderr, "ERROR: CMBlockBufferCreateWithMemoryBlock AU %d failed: %s\n", auIndex, vt_status_str(st).UTF8String);
            break;
        }
        st = CMBlockBufferReplaceDataBytes(avcc.bytes, bbuf, 0, total);
        CMSampleBufferRef sbuf = NULL;
        CMSampleTimingInfo ti;
        ti.duration = CMTimeMake(1, 1000);
        ti.presentationTimeStamp = CMTimeMake(auIndex, 1000);
        ti.decodeTimeStamp = kCMTimeInvalid;
        const size_t sampleSizes[1] = { total };
        if (st == noErr) {
            st = CMSampleBufferCreateReady(kCFAllocatorDefault, bbuf, fmt, 1, 1, &ti, 1, sampleSizes, &sbuf);
        }
        CFRelease(bbuf);
        if (st != noErr || !sbuf) {
            fprintf(stderr, "ERROR: CMSampleBufferCreateReady AU %d failed: %s\n", auIndex, vt_status_str(st).UTF8String);
            break;
        }
        VTDecodeInfoFlags outFlags = 0;
        st = VTDecompressionSessionDecodeFrame(dsession, sbuf, 0, NULL, &outFlags);
        CFRelease(sbuf);
        if (st != noErr) {
            fprintf(stderr, "ERROR: VTDecompressionSessionDecodeFrame AU %d failed: %s\n", auIndex, vt_status_str(st).UTF8String);
            break;
        }
        auIndex++;
    }
    st = VTDecompressionSessionWaitForAsynchronousFrames(dsession);
    if (st != noErr) {
        fprintf(stderr, "ERROR: VTDecompressionSessionWaitForAsynchronousFrames: %s\n", vt_status_str(st).UTF8String);
    }
    VTDecompressionSessionInvalidate(dsession);
    CFRelease(dsession);
    CFRelease(fmt);

    // Sort frames by PTS and assign index.
    NSArray *sorted = [col->frames sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        double pa = [a[@"pts"] doubleValue], pb = [b[@"pts"] doubleValue];
        if (pa < pb) return NSOrderedAscending;
        if (pa > pb) return NSOrderedDescending;
        return NSOrderedSame;
    }];
    NSMutableArray *framesOut = [NSMutableArray arrayWithCapacity:sorted.count];
    int idx = 0;
    for (NSDictionary *e in sorted) {
        NSMutableDictionary *m = [e mutableCopy];
        m[@"index"] = @(idx++);
        [framesOut addObject:m];
    }

    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"tool"] = @"tools/vt_hevc_gen.m";
    result[@"mode"] = @"decode";
    result[@"name"] = name ?: inPath.lastPathComponent;
    result[@"file"] = inPath;
    result[@"bytes"] = @(data.length);
    result[@"sha256"] = sha256_nsdata(data);
    result[@"annexb_nal_count"] = @(nals.count);
    result[@"param_set_count"] = @(ps.count);
    result[@"au_count"] = @(aus.count);
    result[@"frames_decoded"] = @(framesOut.count);
    result[@"decode_error_count"] = @(col->errors.count);
    result[@"decode_errors"] = col->errors;
    result[@"decoder"] = @"VideoToolbox VTDecompressionSession (host macOS, no device)";
    result[@"pixel_format"] = @"420v (kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange), NV12 2-plane";
    result[@"hash_scope"] = @"SHA-256 over active pixel rows only (Y rows then UV rows for sha256_nv12); padding/stride excluded";
    result[@"frames"] = framesOut;

    NSError *jerr = nil;
    NSData *jd = [NSJSONSerialization dataWithJSONObject:result
                                                 options:(NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys)
                                                   error:&jerr];
    if (!jd) {
        fprintf(stderr, "ERROR: JSON serialization failed: %s\n", jerr.localizedDescription.UTF8String);
        return 4;
    }
    if (outJsonPath.length > 0) {
        if (![jd writeToFile:outJsonPath.stringByStandardizingPath options:NSDataWritingAtomic error:&jerr]) {
            fprintf(stderr, "ERROR: cannot write json %s: %s\n", outJsonPath.UTF8String, jerr.localizedDescription.UTF8String);
            return 5;
        }
        fprintf(stderr, "[decode] %s: au=%d frames=%d errors=%d -> %s\n",
                (name ?: inPath.lastPathComponent).UTF8String, (int)aus.count, (int)framesOut.count,
                (int)col->errors.count, outJsonPath.UTF8String);
    } else {
        fwrite(jd.bytes, 1, jd.length, stdout);
        fputc('\n', stdout);
    }

    if (col->errors.count > 0 || framesOut.count != aus.count) return 4;
    return 0;
}

// ============================================================================
// main
// ============================================================================

int main(int argc, const char *argv[])
{
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "usage: %s gen --out <file.h265> --width W --height H --fps F --frames N [--bitrate B]\n"
                            "       %s decode --in <file.h265> [--name label] [--out-json path]\n", argv[0], argv[0]);
            return 2;
        }
        NSString *mode = [NSString stringWithUTF8String:argv[1]];
        NSString *outPath = nil, *inPath = nil, *name = nil, *outJson = nil;
        int w = 1920, h = 1080, fps = 30, frames = 30;
        int64_t bitrate = 0;
        for (int i = 2; i < argc; i++) {
            NSString *a = [NSString stringWithUTF8String:argv[i]];
            if ([a isEqualToString:@"--out"] && i + 1 < argc) outPath = [NSString stringWithUTF8String:argv[++i]];
            else if ([a isEqualToString:@"--in"] && i + 1 < argc) inPath = [NSString stringWithUTF8String:argv[++i]];
            else if ([a isEqualToString:@"--name"] && i + 1 < argc) name = [NSString stringWithUTF8String:argv[++i]];
            else if ([a isEqualToString:@"--out-json"] && i + 1 < argc) outJson = [NSString stringWithUTF8String:argv[++i]];
            else if ([a isEqualToString:@"--width"] && i + 1 < argc) w = atoi(argv[++i]);
            else if ([a isEqualToString:@"--height"] && i + 1 < argc) h = atoi(argv[++i]);
            else if ([a isEqualToString:@"--fps"] && i + 1 < argc) fps = atoi(argv[++i]);
            else if ([a isEqualToString:@"--frames"] && i + 1 < argc) frames = atoi(argv[++i]);
            else if ([a isEqualToString:@"--bitrate"] && i + 1 < argc) bitrate = atoll(argv[++i]);
            else { fprintf(stderr, "ERROR: unknown argument %s\n", argv[i]); return 2; }
        }
        if ([mode isEqualToString:@"gen"]) {
            if (outPath.length == 0 || w <= 0 || h <= 0 || fps <= 0 || frames <= 0) {
                fprintf(stderr, "ERROR: gen requires --out and positive --width/--height/--fps/--frames\n");
                return 2;
            }
            if (bitrate <= 0) bitrate = (fps >= 50) ? 12000000 : 8000000;
            return run_gen(outPath, w, h, fps, frames, bitrate);
        } else if ([mode isEqualToString:@"decode"]) {
            if (inPath.length == 0) {
                fprintf(stderr, "ERROR: decode requires --in\n");
                return 2;
            }
            return run_decode(inPath, name, outJson);
        }
        fprintf(stderr, "ERROR: unknown mode %s\n", argv[1]);
        return 2;
    }
}
