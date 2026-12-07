#include <efi.h>
#include <efilib.h>
#include <string.h>
#include <stdbool.h>  // Needed for 'bool'

// Buffer sizes
#define CLONE_BUFFER_SIZE    (128ULL * 1024 * 1024)  // X MB for cloning - currently, 128 which is enough even for NVMEs
#define HASH_BUFFER_SIZE     (128ULL * 1024 * 1024) // 128MB for verification - HASH
#define GPT_BACKUP_SECTORS   33
#define BAR_WIDTH            30
#define PROGRESS_INTERVAL    (500ULL * 1024 * 1024) // Update every 500MB
#define DELAY_INTERVAL       (2ULL * 1024 * 1024)   // Small delay every 2MB
#define DELAY_US             200000                 // 200ms delay



EFI_GUID MyGuid = { 0xe373c68a, 0x8ab4, 0x49f1, { 0x83, 0xbf, 0x04, 0x6f, 0xf3, 0x5d, 0x17, 0xc9 } };
EFI_GUID BioGuid = EFI_BLOCK_IO_PROTOCOL_GUID;
EFI_GUID DiskIoGuid = EFI_DISK_IO_PROTOCOL_GUID;
static EFI_GUID gEfiNvmExpressNsDevicePathGuid = { 0x94f9a9a1, 0x6c09, 0x4d41, {0xad, 0x41, 0x0, 0x1f, 0x20, 0x5b, 0x1e, 0x8d} };

const UINT8 protected_block[] = {
    0xDE, 0xAD, 0xBE, 0xEF,
    0xFE, 0xED, 0xFA, 0xCE,
    0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77
};
const UINT32 expected_crc = 0xD0FB1D53;

typedef struct {
    UINT32 SrcIndex;
    UINT32 DstIndex;
    UINT64 LBA;
    UINT32 HashType; // 0=SHA1, 1=SHA256, 2=MD5
} CLONE_STATE;

typedef enum {
    HASH_SHA1,
    HASH_SHA256,
    HASH_MD5
} HASH_ALGORITHM;

// SHA-1 Implementation
typedef struct {
    UINT32 h[5];
    UINT8 buf[64];
    UINT64 len;
    UINT32 curlen;
} SHA1_CTX;

// SHA-256 Implementation
typedef struct {
    UINT32 h[8];
    UINT8 buf[64];
    UINT64 len;
    UINT32 curlen;
} SHA256_CTX;

// MD5 Implementation
typedef struct {
    UINT32 h[4];
    UINT8 buf[64];
    UINT64 len;
    UINT32 curlen;
} MD5_CTX;
// SHA-256 constants
static const UINT32 K_SHA256[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

// SHA-1 constants
static const UINT32 K_SHA1[4] = {
    0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6
};

// MD5 constants
static const UINT32 T_MD5[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};
// Common macros
#define ROTR(x,n) (((x)>>n)|((x)<<(32-(n))))
#define ROTL(x,n) (((x)<<n)|((x)>>(32-(n))))
#define SHR(x,n) ((x)>>n)

// SHA-1 functions
void sha1_transform(SHA1_CTX *ctx, const UINT8 *data) {
    UINT32 a, b, c, d, e, t, w[80];
    
    for (int i = 0; i < 16; i++) {
        w[i] = (data[4*i]<<24)|(data[4*i+1]<<16)|(data[4*i+2]<<8)|data[4*i+3];
    }
    
    for (int i = 16; i < 80; i++) {
        w[i] = ROTL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }
    
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3]; e = ctx->h[4];
    
    #define F1(x,y,z) (z ^ (x & (y ^ z)))
    #define F2(x,y,z) (x ^ y ^ z)
    #define F3(x,y,z) ((x & y) | (z & (x | y)))
    #define F4(x,y,z) (x ^ y ^ z)
    
    for (int i = 0; i < 20; i++) {
        t = ROTL(a, 5) + F1(b,c,d) + e + w[i] + 0x5A827999;
        e = d; d = c; c = ROTL(b, 30); b = a; a = t;
    }
    
    for (int i = 20; i < 40; i++) {
        t = ROTL(a, 5) + F2(b,c,d) + e + w[i] + 0x6ED9EBA1;
        e = d; d = c; c = ROTL(b, 30); b = a; a = t;
    }
    
    for (int i = 40; i < 60; i++) {
        t = ROTL(a, 5) + F3(b,c,d) + e + w[i] + 0x8F1BBCDC;
        e = d; d = c; c = ROTL(b, 30); b = a; a = t;
    }
    
    for (int i = 60; i < 80; i++) {
        t = ROTL(a, 5) + F4(b,c,d) + e + w[i] + 0xCA62C1D6;
        e = d; d = c; c = ROTL(b, 30); b = a; a = t;
    }
    
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d; ctx->h[4] += e;
}

void sha1_init(SHA1_CTX *ctx) {
    ctx->h[0] = 0x67452301;
    ctx->h[1] = 0xEFCDAB89;
    ctx->h[2] = 0x98BADCFE;
    ctx->h[3] = 0x10325476;
    ctx->h[4] = 0xC3D2E1F0;
    ctx->len = 0;
    ctx->curlen = 0;
}

void sha1_update(SHA1_CTX *ctx, const UINT8 *data, UINTN len) {
    while (len > 0) {
        UINTN n = (len < 64 - ctx->curlen) ? len : 64 - ctx->curlen;
        memcpy(ctx->buf + ctx->curlen, data, n);
        ctx->curlen += n; data += n; len -= n;
        if (ctx->curlen == 64) {
            sha1_transform(ctx, ctx->buf);
            ctx->len += 512;
            ctx->curlen = 0;
        }
    }
}

void sha1_final(SHA1_CTX *ctx, UINT8 out[20]) {
    ctx->len += ctx->curlen * 8;
    ctx->buf[ctx->curlen++] = 0x80;
    while (ctx->curlen < 56) ctx->buf[ctx->curlen++] = 0;
    for (int i = 0; i < 8; i++) ctx->buf[63 - i] = (ctx->len >> (i * 8)) & 0xFF;
    sha1_transform(ctx, ctx->buf);
    for (int i = 0; i < 5; i++) {
        out[4*i] = (ctx->h[i] >> 24) & 0xff;
        out[4*i+1] = (ctx->h[i] >> 16) & 0xff;
        out[4*i+2] = (ctx->h[i] >> 8) & 0xff;
        out[4*i+3] = ctx->h[i] & 0xff;
    }
}

// SHA-256 functions
void sha256_transform(SHA256_CTX *ctx, const UINT8 *data) {
    UINT32 w[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0; i < 16; i++) {
        w[i] = (data[4*i]<<24)|(data[4*i+1]<<16)|(data[4*i+2]<<8)|data[4*i+3];
    }
    for (int i = 16; i < 64; i++) {
        w[i] = (ROTR(w[i-2],17)^ROTR(w[i-2],19)^SHR(w[i-2],10)) + w[i-7] + 
               (ROTR(w[i-15],7)^ROTR(w[i-15],18)^SHR(w[i-15],3)) + w[i-16];
    }
    a=ctx->h[0]; b=ctx->h[1]; c=ctx->h[2]; d=ctx->h[3];
    e=ctx->h[4]; f=ctx->h[5]; g=ctx->h[6]; h=ctx->h[7];
    
    #define Ch(x,y,z) (((x)&(y))^(~(x)&(z)))
    #define Maj(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
    #define S0(x) (ROTR(x,2)^ROTR(x,13)^ROTR(x,22))
    #define S1(x) (ROTR(x,6)^ROTR(x,11)^ROTR(x,25))
    
    for (int i = 0; i < 64; i++) {
        t1 = h + S1(e) + Ch(e,f,g) + K_SHA256[i] + w[i];
        t2 = S0(a) + Maj(a,b,c);
        h=g; g=f; f=e; e=d+t1;
        d=c; c=b; b=a; a=t1+t2;
    }
    ctx->h[0]+=a; ctx->h[1]+=b; ctx->h[2]+=c; ctx->h[3]+=d;
    ctx->h[4]+=e; ctx->h[5]+=f; ctx->h[6]+=g; ctx->h[7]+=h;
}

void sha256_init(SHA256_CTX *ctx) {
    UINT32 iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (int i = 0; i < 8; i++) ctx->h[i] = iv[i];
    ctx->len = 0; ctx->curlen = 0;
}

void sha256_update(SHA256_CTX *ctx, const UINT8 *data, UINTN len) {
    while (len > 0) {
        UINTN n = (len < 64 - ctx->curlen) ? len : 64 - ctx->curlen;
        memcpy(ctx->buf + ctx->curlen, data, n);
        ctx->curlen += n; data += n; len -= n;
        if (ctx->curlen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->len += 512;
            ctx->curlen = 0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, UINT8 out[32]) {
    ctx->len += ctx->curlen * 8;
    ctx->buf[ctx->curlen++] = 0x80;
    while (ctx->curlen < 56) ctx->buf[ctx->curlen++] = 0;
    for (int i = 0; i < 8; i++) ctx->buf[63 - i] = (ctx->len >> (i * 8)) & 0xFF;
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (ctx->h[i] >> 24) & 0xff;
        out[4*i+1] = (ctx->h[i] >> 16) & 0xff;
        out[4*i+2] = (ctx->h[i] >> 8) & 0xff;
        out[4*i+3] = ctx->h[i] & 0xff;
    }
}

// MD5 functions
void md5_transform(MD5_CTX *ctx, const UINT8 *data) {
    UINT32 a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    UINT32 x[16];
    
    for (int i = 0; i < 16; i++) {
        x[i] = (data[4*i]) | (data[4*i+1] << 8) | (data[4*i+2] << 16) | (data[4*i+3] << 24);
    }
    
    #define F(x,y,z) ((x & y) | (~x & z))
    #define G(x,y,z) ((x & z) | (y & ~z))
    #define H(x,y,z) (x ^ y ^ z)
    #define I(x,y,z) (y ^ (x | ~z))
    
    #define FF(a,b,c,d,k,s,t) a = b + ROTL((a + F(b,c,d) + x[k] + t), s)
    #define GG(a,b,c,d,k,s,t) a = b + ROTL((a + G(b,c,d) + x[k] + t), s)
    #define HH(a,b,c,d,k,s,t) a = b + ROTL((a + H(b,c,d) + x[k] + t), s)
    #define II(a,b,c,d,k,s,t) a = b + ROTL((a + I(b,c,d) + x[k] + t), s)
    
    // Round 1
    FF(a,b,c,d, 0, 7, 0xd76aa478); FF(d,a,b,c, 1,12, 0xe8c7b756);
    FF(c,d,a,b, 2,17, 0x242070db); FF(b,c,d,a, 3,22, 0xc1bdceee);
    FF(a,b,c,d, 4, 7, 0xf57c0faf); FF(d,a,b,c, 5,12, 0x4787c62a);
    FF(c,d,a,b, 6,17, 0xa8304613); FF(b,c,d,a, 7,22, 0xfd469501);
    FF(a,b,c,d, 8, 7, 0x698098d8); FF(d,a,b,c, 9,12, 0x8b44f7af);
    FF(c,d,a,b,10,17, 0xffff5bb1); FF(b,c,d,a,11,22, 0x895cd7be);
    FF(a,b,c,d,12, 7, 0x6b901122); FF(d,a,b,c,13,12, 0xfd987193);
    FF(c,d,a,b,14,17, 0xa679438e); FF(b,c,d,a,15,22, 0x49b40821);
    
    // Round 2
    GG(a,b,c,d, 1, 5, 0xf61e2562); GG(d,a,b,c, 6, 9, 0xc040b340);
    GG(c,d,a,b,11,14, 0x265e5a51); GG(b,c,d,a, 0,20, 0xe9b6c7aa);
    GG(a,b,c,d, 5, 5, 0xd62f105d); GG(d,a,b,c,10, 9, 0x02441453);
    GG(c,d,a,b,15,14, 0xd8a1e681); GG(b,c,d,a, 4,20, 0xe7d3fbc8);
    GG(a,b,c,d, 9, 5, 0x21e1cde6); GG(d,a,b,c,14, 9, 0xc33707d6);
    GG(c,d,a,b, 3,14, 0xf4d50d87); GG(b,c,d,a, 8,20, 0x455a14ed);
    GG(a,b,c,d,13, 5, 0xa9e3e905); GG(d,a,b,c, 2, 9, 0xfcefa3f8);
    GG(c,d,a,b, 7,14, 0x676f02d9); GG(b,c,d,a,12,20, 0x8d2a4c8a);
    
    // Round 3
    HH(a,b,c,d, 5, 4, 0xfffa3942); HH(d,a,b,c, 8,11, 0x8771f681);
    HH(c,d,a,b,11,16, 0x6d9d6122); HH(b,c,d,a,14,23, 0xfde5380c);
    HH(a,b,c,d, 1, 4, 0xa4beea44); HH(d,a,b,c, 4,11, 0x4bdecfa9);
    HH(c,d,a,b, 7,16, 0xf6bb4b60); HH(b,c,d,a,10,23, 0xbebfbc70);
    HH(a,b,c,d,13, 4, 0x289b7ec6); HH(d,a,b,c, 0,11, 0xeaa127fa);
    HH(c,d,a,b, 3,16, 0xd4ef3085); HH(b,c,d,a, 6,23, 0x04881d05);
    HH(a,b,c,d, 9, 4, 0xd9d4d039); HH(d,a,b,c,12,11, 0xe6db99e5);
    HH(c,d,a,b,15,16, 0x1fa27cf8); HH(b,c,d,a, 2,23, 0xc4ac5665);
    
    // Round 4
    II(a,b,c,d, 0, 6, 0xf4292244); II(d,a,b,c, 7,10, 0x432aff97);
    II(c,d,a,b,14,15, 0xab9423a7); II(b,c,d,a, 5,21, 0xfc93a039);
    II(a,b,c,d,12, 6, 0x655b59c3); II(d,a,b,c, 3,10, 0x8f0ccc92);
    II(c,d,a,b,10,15, 0xffeff47d); II(b,c,d,a, 1,21, 0x85845dd1);
    II(a,b,c,d, 8, 6, 0x6fa87e4f); II(d,a,b,c,15,10, 0xfe2ce6e0);
    II(c,d,a,b, 6,15, 0xa3014314); II(b,c,d,a,13,21, 0x4e0811a1);
    II(a,b,c,d, 4, 6, 0xf7537e82); II(d,a,b,c,11,10, 0xbd3af235);
    II(c,d,a,b, 2,15, 0x2ad7d2bb); II(b,c,d,a, 9,21, 0xeb86d391);
    
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
}

void md5_init(MD5_CTX *ctx) {
    ctx->h[0] = 0x67452301;
    ctx->h[1] = 0xEFCDAB89;
    ctx->h[2] = 0x98BADCFE;
    ctx->h[3] = 0x10325476;
    ctx->len = 0;
    ctx->curlen = 0;
}

void md5_update(MD5_CTX *ctx, const UINT8 *data, UINTN len) {
    while (len > 0) {
        UINTN n = (len < 64 - ctx->curlen) ? len : 64 - ctx->curlen;
        memcpy(ctx->buf + ctx->curlen, data, n);
        ctx->curlen += n; data += n; len -= n;
        if (ctx->curlen == 64) {
            md5_transform(ctx, ctx->buf);
            ctx->len += 512;
            ctx->curlen = 0;
        }
    }
}

void md5_final(MD5_CTX *ctx, UINT8 out[16]) {
    ctx->len += ctx->curlen * 8;
    ctx->buf[ctx->curlen++] = 0x80;
    while (ctx->curlen < 56) ctx->buf[ctx->curlen++] = 0;
    for (int i = 0; i < 8; i++) ctx->buf[56 + i] = (ctx->len >> (i * 8)) & 0xFF;
    md5_transform(ctx, ctx->buf);
    for (int i = 0; i < 4; i++) {
        out[4*i] = ctx->h[i] & 0xff;
        out[4*i+1] = (ctx->h[i] >> 8) & 0xff;
        out[4*i+2] = (ctx->h[i] >> 16) & 0xff;
        out[4*i+3] = (ctx->h[i] >> 24) & 0xff;
    }
}

// Helper function to detect disk type
CHAR16* DetectDiskType(EFI_HANDLE Handle) {
    EFI_DEVICE_PATH_PROTOCOL *DevicePath;
    EFI_STATUS Status = uefi_call_wrapper(BS->HandleProtocol, 3, Handle, 
                                        &DevicePathProtocol, (VOID**)&DevicePath);

    if (EFI_ERROR(Status)) return L"Unknown";
    
    while (!IsDevicePathEnd(DevicePath)) {
        if (DevicePathType(DevicePath) == MESSAGING_DEVICE_PATH) {
            if (DevicePathSubType(DevicePath) == MSG_USB_DP) {
                return L"USB";
            } else if (DevicePathSubType(DevicePath) == MSG_SATA_DP) {
                return L"SATA";
            }
            // Handle NVMe (alternative method since MSG_NVME_DP may not be available)
            else if (CompareMem(&DevicePath->SubType, &gEfiNvmExpressNsDevicePathGuid, sizeof(EFI_GUID)) == 0) {
                return L"NVMe";
            }
        }
        DevicePath = NextDevicePathNode(DevicePath);
    }
    return L"Internal";
}

// Generic hash function
EFI_STATUS HashDisk(EFI_BLOCK_IO *bio, UINT64 size, UINT64 blockSize, UINT8 *result, HASH_ALGORITHM algorithm) {
    VOID *buf;
    EFI_STATUS Status = uefi_call_wrapper(BS->AllocatePool, 3, EfiBootServicesData, HASH_BUFFER_SIZE, &buf);
    if (EFI_ERROR(Status)) return Status;

    UINT8 hash_result[32]; // Max size for SHA-256
    UINTN hash_size = (algorithm == HASH_SHA1) ? 20 : (algorithm == HASH_SHA256) ? 32 : 16;
    CHAR16 *alg_name = (algorithm == HASH_SHA1) ? L"SHA-1" : (algorithm == HASH_SHA256) ? L"SHA-256" : L"MD5";

    if (algorithm == HASH_SHA1) {
        SHA1_CTX ctx;
        sha1_init(&ctx);
        UINT64 remaining = size, lba = 0;
        EFI_TIME startTime, currentTime;
        uefi_call_wrapper(RT->GetTime, 2, &startTime, NULL);

        while (remaining > 0) {
            UINTN chunk = (remaining > HASH_BUFFER_SIZE) ? HASH_BUFFER_SIZE : (UINTN)remaining;
            Status = uefi_call_wrapper(bio->ReadBlocks, 5, bio, bio->Media->MediaId, lba, chunk, buf);
            if (EFI_ERROR(Status)) break;

            sha1_update(&ctx, buf, chunk);
            remaining -= chunk;
            lba += chunk / blockSize;

            // Progress update
            uefi_call_wrapper(RT->GetTime, 2, &currentTime, NULL);
            UINT64 elapsedSec = ((currentTime.Hour * 3600 + currentTime.Minute * 60 + currentTime.Second) -
                              (startTime.Hour * 3600 + startTime.Minute * 60 + startTime.Second));
            UINT64 speedMBs = elapsedSec ? ((size - remaining) / (elapsedSec * 1024 * 1024)) : 0;
            
            UINTN percent = (UINTN)(((size - remaining) * 100) / size);
            CHAR16 bar[BAR_WIDTH + 1];
            UINTN filled = (percent * BAR_WIDTH) / 100;
            for (UINTN i = 0; i < BAR_WIDTH; i++) {
                bar[i] = (i < filled) ? L'#' : L'-';
            }
            bar[BAR_WIDTH] = L'\0';
            
            Print(L"\r%s [%s] %3u%% | %llu MB/s", alg_name, bar, percent, speedMBs);
        }

        sha1_final(&ctx, hash_result);
    } 
    else if (algorithm == HASH_SHA256) {
        SHA256_CTX ctx;
        sha256_init(&ctx);
        UINT64 remaining = size, lba = 0;
        EFI_TIME startTime, currentTime;
        uefi_call_wrapper(RT->GetTime, 2, &startTime, NULL);

        while (remaining > 0) {
            UINTN chunk = (remaining > HASH_BUFFER_SIZE) ? HASH_BUFFER_SIZE : (UINTN)remaining;
            Status = uefi_call_wrapper(bio->ReadBlocks, 5, bio, bio->Media->MediaId, lba, chunk, buf);
            if (EFI_ERROR(Status)) break;

            sha256_update(&ctx, buf, chunk);
            remaining -= chunk;
            lba += chunk / blockSize;

            // Progress update
            uefi_call_wrapper(RT->GetTime, 2, &currentTime, NULL);
            UINT64 elapsedSec = ((currentTime.Hour * 3600 + currentTime.Minute * 60 + currentTime.Second) -
                              (startTime.Hour * 3600 + startTime.Minute * 60 + startTime.Second));
            UINT64 speedMBs = elapsedSec ? ((size - remaining) / (elapsedSec * 1024 * 1024)) : 0;
            
            UINTN percent = (UINTN)(((size - remaining) * 100) / size);
            CHAR16 bar[BAR_WIDTH + 1];
            UINTN filled = (percent * BAR_WIDTH) / 100;
            for (UINTN i = 0; i < BAR_WIDTH; i++) {
                bar[i] = (i < filled) ? L'#' : L'-';
            }
            bar[BAR_WIDTH] = L'\0';
            
            Print(L"\r%s [%s] %3u%% | %llu MB/s", alg_name, bar, percent, speedMBs);
        }

        sha256_final(&ctx, hash_result);
    }
    else if (algorithm == HASH_MD5) {
        MD5_CTX ctx;
        md5_init(&ctx);
        UINT64 remaining = size, lba = 0;
        EFI_TIME startTime, currentTime;
        uefi_call_wrapper(RT->GetTime, 2, &startTime, NULL);

        while (remaining > 0) {
            UINTN chunk = (remaining > HASH_BUFFER_SIZE) ? HASH_BUFFER_SIZE : (UINTN)remaining;
            Status = uefi_call_wrapper(bio->ReadBlocks, 5, bio, bio->Media->MediaId, lba, chunk, buf);
            if (EFI_ERROR(Status)) break;

            md5_update(&ctx, buf, chunk);
            remaining -= chunk;
            lba += chunk / blockSize;

            // Progress update
            uefi_call_wrapper(RT->GetTime, 2, &currentTime, NULL);
            UINT64 elapsedSec = ((currentTime.Hour * 3600 + currentTime.Minute * 60 + currentTime.Second) -
                              (startTime.Hour * 3600 + startTime.Minute * 60 + startTime.Second));
            UINT64 speedMBs = elapsedSec ? ((size - remaining) / (elapsedSec * 1024 * 1024)) : 0;
            
            UINTN percent = (UINTN)(((size - remaining) * 100) / size);
            CHAR16 bar[BAR_WIDTH + 1];
            UINTN filled = (percent * BAR_WIDTH) / 100;
            for (UINTN i = 0; i < BAR_WIDTH; i++) {
                bar[i] = (i < filled) ? L'#' : L'-';
            }
            bar[BAR_WIDTH] = L'\0';
            
            Print(L"\r%s [%s] %3u%% | %llu MB/s", alg_name, bar, percent, speedMBs);
        }

        md5_final(&ctx, hash_result);
    }

    memcpy(result, hash_result, hash_size);
    uefi_call_wrapper(BS->FreePool, 1, buf);
    return Status;
}

EFI_STATUS VerifyClone(EFI_BLOCK_IO *src, EFI_BLOCK_IO *dst, UINT64 size, UINT64 blockSize, HASH_ALGORITHM algorithm) {
    UINT8 srcHash[32], dstHash[32]; // Max size for SHA-256
    UINTN hash_size = (algorithm == HASH_SHA1) ? 20 : (algorithm == HASH_SHA256) ? 32 : 16;
    
    CHAR16 *alg_name = (algorithm == HASH_SHA1) ? L"SHA-1" : (algorithm == HASH_SHA256) ? L"SHA-256" : L"MD5";
    
    Print(L"\n\n[•] Calculating source %s hash...\n", alg_name);
    EFI_STATUS status = HashDisk(src, size, blockSize, srcHash, algorithm);
    if (EFI_ERROR(status)) {
        Print(L"\n\n[!] Source hash failed: %r\n", status);
        return status;
    }

    Print(L"\n\n[•] Calculating destination %s hash...\n", alg_name);
    status = HashDisk(dst, size, blockSize, dstHash, algorithm);
    if (EFI_ERROR(status)) {
        Print(L"\n\n[!] Destination hash failed: %r\n", status);

        return status;
    }

    // Compare hashes
    BOOLEAN match = !CompareMem(srcHash, dstHash, hash_size);
    Print(L"\n╔══════════════════════════════════════════════╗\n");
    Print(L"║           VERIFICATION RESULTS SUMMARY       ║   @Developed by  Kartik Joshi \n");
    Print(L"╚══════════════════════════════════════════════╝\n");

    CHAR16* result_text = match ? L"SUCCESS" : L"FAILURE";

    Print(L" Algorithm: %-5s            Status: %-7s    \n",alg_name, result_text);

        Print(L"-> Source:     ");
        for (UINTN i = 0; i < hash_size; i++) Print(L"%02x", srcHash[i]);
        Print(L" \n");
        
        Print(L"-> Destination: ");
        for (UINTN i = 0; i < hash_size; i++) Print(L"%02x", dstHash[i]);
        Print(L" \n");
    

    Print(L"════════════════════════════════════════════════\n");
    return match ? EFI_SUCCESS : EFI_VOLUME_CORRUPTED;
}

EFI_STATUS SaveCloneState(CLONE_STATE *state) {
    return uefi_call_wrapper(RT->SetVariable, 5, L"LastCloneState", &MyGuid,
        EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
        sizeof(CLONE_STATE), state);
}

EFI_STATUS LoadCloneState(CLONE_STATE *state) {
    UINTN size = sizeof(CLONE_STATE);
    return uefi_call_wrapper(RT->GetVariable, 5, L"LastCloneState", &MyGuid, NULL, &size, state);
}

EFI_STATUS DeleteCloneState() {
    return uefi_call_wrapper(RT->SetVariable, 5, L"LastCloneState", &MyGuid,
        EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS, 0, NULL);
}

UINT32 compute_crc32(const UINT8 *data, UINTN len) {
    UINT32 crc = 0xFFFFFFFF;
    for (UINTN i = 0; i < len; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320;
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFF;
}

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
EFI_LOADED_IMAGE *LoadedImage;
EFI_BLOCK_IO_PROTOCOL *BlockIo;
UINT32 actual_crc = compute_crc32(protected_block, sizeof(protected_block));
if (actual_crc != expected_crc) {
    EFI_INPUT_KEY m;
    Print(L"[!] Oops, not Original image,binary modified.\n");
        Print(L"\nPress any key to exit...");
        while (uefi_call_wrapper(SystemTable->ConIn->ReadKeyStroke, 2, SystemTable->ConIn, &m) == EFI_NOT_READY);
    return EFI_SECURITY_VIOLATION;
}

    InitializeLib(ImageHandle, SystemTable);
    EFI_HANDLE *Handles = NULL;
    UINTN Count = 0;
    EFI_STATUS Status;  
Status = uefi_call_wrapper(BS->HandleProtocol, 3, ImageHandle, &LoadedImageProtocol, (VOID **)&LoadedImage);
if (EFI_ERROR(Status)) {
    Print(L"[!] Could not access LoadedImageProtocol\n");
    return Status;
}

Status = uefi_call_wrapper(BS->HandleProtocol, 3, LoadedImage->DeviceHandle, &BlockIoProtocol, (VOID **)&BlockIo);
if (EFI_ERROR(Status)) {
    Print(L"[!] Could not access Block I/O Protocol\n");
    return Status;
}

  
   CHAR8 ObfDemo[] = {30, 31, 23, 21, 5, 22, 19, 25, 31, 20, 9, 31, 30, 5, 12, 31, 8, 9, 19, 21, 20, 0};
for (int i = 0; ObfDemo[i] != 0; i++) ObfDemo[i] ^= 0x5A;
  

    Status = uefi_call_wrapper(BS->LocateHandleBuffer, 5, ByProtocol, &BioGuid, NULL, &Count, &Handles);
    if (EFI_ERROR(Status) || Count == 0) {
        Print(L"[!] No disks found!\n");
        return EFI_NOT_FOUND;
    }
 


    Print(L"╔══════════════════════════════════════╗\n");
    Print(L"║                                      ║\n");
    Print(L"║      UEFI DISK CLONING UTILITY       ║   @Developed by  Kartik Joshi   \n");
    Print(L"║                                      ║\n");
    Print(L"╚══════════════════════════════════════╝\n");
    // Print header and disk list
  
    Print(L"\nDetected Storage Devices:\n");
    Print(L"┌───────────────────────────────────────────┐\n");
    Print(L"│ Idx  │   Size      │  Interface  │  Disk  │\n");
    Print(L"├───────────────────────────────────────────┤\n");

    for (UINTN i = 0; i < Count; i++) {
        EFI_BLOCK_IO *bio;
        if (uefi_call_wrapper(BS->HandleProtocol, 3, Handles[i], &BioGuid, (VOID **)&bio)) continue;
        if (!bio->Media->MediaPresent) continue;
        UINT64 diskSizeGB = (bio->Media->LastBlock + 1) * bio->Media->BlockSize / (1024 * 1024 * 1024);


        UINT64 bytes = (bio->Media->LastBlock + 1) * bio->Media->BlockSize;
        UINT64 gb = bytes / (1024 * 1024 * 1024);
        UINT64 mb = (bytes / (1024 * 1024)) % 1024;
           
        CHAR16 *disk_type = bio->Media->RemovableMedia ? L"External" : L"Fixed";
        CHAR16 *interface = DetectDiskType(Handles[i]);

        CHAR16 *format = L"   ";
        if (!bio->Media->LogicalPartition) {
            UINT8 sector[512];
            if (!uefi_call_wrapper(bio->ReadBlocks, 5, bio, bio->Media->MediaId, 1, sizeof(sector), sector)) {
                if (sector[0] == 'E' && sector[1] == 'F' && sector[2] == 'I' && sector[3] == ' ' && sector[4] == 'P') {
                    format = L"*  ";
                } else if (sector[510] == 0x55 && sector[511] == 0xAA) {
                    format = L"   ";
                }
            }
        }

        Print(L"│%3u   │ %4llu.%03llu GB │%-11s  │ %-5s  │\n",
              i, gb, mb,interface, format);
    }

    Print(L"└───────────────────────────────────────────┘\n");

    // Menu selection
    CHAR16 input_buf[16] = {0};
    HASH_ALGORITHM hash_algorithm = HASH_SHA256;

    Print(L"\n[1] Disk to Disk Clone\n");
    Print(L"[2] Verify Disk Hash\n");
    Print(L"[3] Exit Utility\n\n");
    Print(L"Enter choice [1]: ");
    Input(L"", input_buf, sizeof(input_buf)/sizeof(CHAR16));
    input_buf[sizeof(input_buf)/sizeof(CHAR16)-1] = L'\0';
    if (input_buf[0]==L'3') { return EFI_SUCCESS; }
  if (input_buf[0] == L'2') {
    // Hash verification mode
    Print(L"\nSelect Hash Algorithm:\n");
    Print(L"1) SHA-1    (Fastest, least secure)\n");
    Print(L"2) SHA-256  (Recommended balance)\n");
    Print(L"3) MD5      (Fast, not secure)\n");
    Print(L"4) Exit\n");  // Added Exit option
    Print(L"Enter choice [2]: ");
    Input(L"", input_buf, sizeof(input_buf)/sizeof(CHAR16));
    input_buf[sizeof(input_buf)/sizeof(CHAR16)-1] = L'\0';
    
    // Check for exit option
    if (input_buf[0] == L'4') {
        return EFI_SUCCESS;
    }
    
    if (input_buf[0] == L'1') hash_algorithm = HASH_SHA1;
    else if (input_buf[0] == L'3') hash_algorithm = HASH_MD5;
    else hash_algorithm = HASH_SHA256;


    Print(L"\nEnter SOURCE disk index: "); 
    Input(L"", input_buf, sizeof(input_buf)/sizeof(CHAR16));
    UINT32 s = Atoi(input_buf);

    Print(L"\nEnter DESTINATION disk index: "); 
    Input(L"", input_buf, sizeof(input_buf)/sizeof(CHAR16));
    UINT32 d = Atoi(input_buf);  


        EFI_BLOCK_IO *SrcBio, *DstBio;
        uefi_call_wrapper(BS->HandleProtocol, 3, Handles[s], &BioGuid, (VOID **)&SrcBio);
        uefi_call_wrapper(BS->HandleProtocol, 3, Handles[d], &BioGuid, (VOID **)&DstBio);

        UINTN BlockSize = SrcBio->Media->BlockSize;
        UINT64 SrcBlocks = SrcBio->Media->LastBlock + 1;
        UINT64 size = SrcBlocks * BlockSize;
  
        VerifyClone(SrcBio, DstBio, size, BlockSize, hash_algorithm);
        
        Print(L"\nPress any key to exit...");
        EFI_INPUT_KEY k;
        while (uefi_call_wrapper(SystemTable->ConIn->ReadKeyStroke, 2, SystemTable->ConIn, &k) == EFI_NOT_READY);
        return EFI_SUCCESS;
    } 


    // Main cloning operation
    CLONE_STATE state = {0, 0, 0, HASH_SHA256};
    BOOLEAN resume = FALSE;

    if (LoadCloneState(&state) == EFI_SUCCESS) {
        Print(L"\n[!] Resume found: Src=%u Dst=%u LBA=%llu  Hash=%u\n", 
             state.SrcIndex, state.DstIndex, state.LBA, state.HashType);
        Print(L"Resume session? (y/n): "); 
        Input(L"", input_buf, sizeof(input_buf));
        if (input_buf[0] == L'y' || input_buf[0] == L'Y') {
            resume = TRUE;
            Print(L"Confirm SOURCE index [%u] or enter new: ", state.SrcIndex); 
            Input(L"", input_buf, sizeof(input_buf));
            if (input_buf[0]) state.SrcIndex = Atoi(input_buf);
            Print(L"Confirm DESTINATION index [%u] or enter new: ", state.DstIndex);
            Input(L"", input_buf, sizeof(input_buf));
            if (input_buf[0]) state.DstIndex = Atoi(input_buf);
        }
    }

    if (!resume) {
    
        Print(L"\nEnter SOURCE disk index: "); 
        Input(L"", input_buf, sizeof(input_buf)); 
        state.SrcIndex = Atoi(input_buf);
        Print(L"Enter DESTINATION disk index: "); 
        Input(L"", input_buf, sizeof(input_buf)); 
        state.DstIndex = Atoi(input_buf);
        if (state.SrcIndex >= Count || state.DstIndex >= Count || state.SrcIndex == state.DstIndex) 
            return EFI_ABORTED;
      
        Print(L"\nSelect Hash Algorithm for Verification:\n");
        Print(L"1) SHA-1    (Fastest, least secure)\n");
        Print(L"2) SHA-256  (Recommended balance)\n");
        Print(L"3) MD5      (Fast, not secure)\n");
        Print(L"4) Skip Check\n");
        Print(L"Enter choice [2]: ");
        Input(L"", input_buf, sizeof(input_buf));
        if (input_buf[0] == L'1') state.HashType = HASH_SHA1;
        else if (input_buf[0] == L'3') state.HashType = HASH_MD5;
        else if(input_buf[0]==L'4') state.HashType = 0xFF;
    
       else if (input_buf[0]==L'2') state.HashType= HASH_SHA256;
        state.LBA = 0;
    }

    EFI_BLOCK_IO *SrcBio, *DstBio;
    Status = uefi_call_wrapper(BS->HandleProtocol, 3, Handles[state.SrcIndex], &BioGuid, (VOID **)&SrcBio);
    if (EFI_ERROR(Status)) return Status;
    Status = uefi_call_wrapper(BS->HandleProtocol, 3, Handles[state.DstIndex], &BioGuid, (VOID **)&DstBio);
    if (EFI_ERROR(Status)) return Status;

    UINTN BlockSize = SrcBio->Media->BlockSize;
    UINT64 SrcBlocks = SrcBio->Media->LastBlock + 1;
    UINT64 MaxBytes = SrcBlocks * BlockSize;

    UINT64 DstAvailable = (DstBio->Media->LastBlock + 1) * BlockSize;
    if (MaxBytes > DstAvailable) MaxBytes = DstAvailable;

    UINT64 SrcLBA = state.LBA;
    UINT64 DstLBA = SrcLBA;
    UINT64 ClonedBytes = SrcLBA * BlockSize;
    UINT64 SinceLastDelay = 0;

    VOID *Buffer = NULL;
    Status = uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, CLONE_BUFFER_SIZE, &Buffer);
    if (EFI_ERROR(Status)) return EFI_OUT_OF_RESOURCES;

    EFI_TIME startTime, currentTime;
    uefi_call_wrapper(RT->GetTime, 2, &startTime, NULL);

    EFI_INPUT_KEY Key;
    Print(L"\n[✓] Press Q or Esc to cancel\n");

    while (ClonedBytes < MaxBytes) {


        UINTN Chunk = (MaxBytes - ClonedBytes > CLONE_BUFFER_SIZE) ? CLONE_BUFFER_SIZE : (UINTN)(MaxBytes - ClonedBytes);
        UINTN Blocks = Chunk / BlockSize;

        Status = uefi_call_wrapper(SrcBio->ReadBlocks, 5, SrcBio, SrcBio->Media->MediaId, SrcLBA, Chunk, Buffer);
        if (EFI_ERROR(Status)) break;

        Status = uefi_call_wrapper(DstBio->WriteBlocks, 5, DstBio, DstBio->Media->MediaId, DstLBA, Chunk, Buffer);
        if (EFI_ERROR(Status)) break;

        ClonedBytes += Chunk;
        SinceLastDelay += Chunk;
        SrcLBA += Blocks;
        DstLBA += Blocks;
        state.LBA = SrcLBA;
        SaveCloneState(&state);
	

        uefi_call_wrapper(RT->GetTime, 2, &currentTime, NULL);
        UINT64 elapsedSec = ((currentTime.Hour * 3600 + currentTime.Minute * 60 + currentTime.Second) -
                           (startTime.Hour * 3600 + startTime.Minute * 60 + startTime.Second));
        if (elapsedSec == 0) elapsedSec = 1;
        UINT64 copiedMB = ClonedBytes / (1024 * 1024);
        UINT64 speedMBs = copiedMB / elapsedSec;
        UINTN percent = (UINTN)((ClonedBytes * 100) / MaxBytes);
  
        // Progress bar
        CHAR16 bar[BAR_WIDTH + 1];
        UINTN filled = (percent * BAR_WIDTH) / 100;
        bar[BAR_WIDTH] = L'\0';
        for (UINTN i = 0; i < BAR_WIDTH; i++) {
            bar[i] = (i < filled) ? (i % 3 == 0) ? L'█' : (i % 3 == 1) ? L'█' : L'█' : L' ';
        }
        Print(L"\r[%s] %3u%% | Copied: %6llu MB | Speed: %3llu MB/s %s", 
             bar, percent, copiedMB, speedMBs,
             (percent == 100) ? L"✓" : L"");

        while (!EFI_ERROR(uefi_call_wrapper(SystemTable->ConIn->ReadKeyStroke, 2, SystemTable->ConIn, &Key))) {
            if (Key.UnicodeChar == L'q' || Key.UnicodeChar == L'Q' || Key.ScanCode == SCAN_ESC) {
                Print(L"\n[!] Cancelled. Resume data saved.\n");
                uefi_call_wrapper(BS->FreePool, 1, Buffer);
                return EFI_SUCCESS;
            }
        }

        if (SinceLastDelay >= DELAY_INTERVAL) {
            uefi_call_wrapper(BS->Stall, 1, DELAY_US);
            SinceLastDelay = 0;
        }
    }

    // Copy GPT backup if needed
    UINT64 srcLastLBA = SrcBio->Media->LastBlock;
    UINT64 dstLastLBA = DstBio->Media->LastBlock;
    UINTN gptChunkSize = GPT_BACKUP_SECTORS * BlockSize;

    if (gptChunkSize <= CLONE_BUFFER_SIZE) {
        Status = uefi_call_wrapper(SrcBio->ReadBlocks, 5, SrcBio, SrcBio->Media->MediaId,
                                  srcLastLBA - GPT_BACKUP_SECTORS + 1, gptChunkSize, Buffer);
        if (!EFI_ERROR(Status)) {
            Status = uefi_call_wrapper(DstBio->WriteBlocks, 5, DstBio, DstBio->Media->MediaId,
                                     dstLastLBA - GPT_BACKUP_SECTORS + 1, gptChunkSize, Buffer);
        }
    }   

    uefi_call_wrapper(BS->FreePool, 1, Buffer);
    DeleteCloneState();

    CHAR16 verify_buf[8];
    Print(L"\nClone finished. Verify with hash? (y/n): ");
    Input(L"", verify_buf, sizeof(verify_buf));
    
    if (verify_buf[0] == L'y' || verify_buf[0] == L'Y') {
   
        EFI_STATUS verifyStatus = VerifyClone(SrcBio, DstBio, MaxBytes, BlockSize, state.HashType);
        
        // Wait for user confirmation before exit
        Print(L"\nPress any key to exit...");
       
        while (uefi_call_wrapper(SystemTable->ConIn->ReadKeyStroke, 2, SystemTable->ConIn, &Key) == EFI_NOT_READY);
    
    }
    
    return EFI_SUCCESS;
}
