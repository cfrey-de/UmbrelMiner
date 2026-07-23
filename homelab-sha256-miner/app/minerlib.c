// ============================================================================
//  minerlib.c  --  Schneller SHA-256d Mining-Hotpath als Shared Library
// ----------------------------------------------------------------------------
//  Wird von der Python-App per ctypes geladen. Python macht Netzwerk/Dashboard/
//  Steuerung; diese Library macht den heissen Teil: aus einem 80-Byte-Header
//  (Midstate schon vorberechenbar) einen Nonce-Bereich durchsuchen und den
//  ersten Nonce zurueckgeben, dessen SHA-256d-Hash <= Target ist.
//
//  Nutzt SHA-NI wenn verfuegbar (Laufzeit-Erkennung), sonst skalaren Fallback.
//
//  Bauen (macht das Dockerfile automatisch):
//    gcc -O3 -march=native -fPIC -shared -o libminer.so minerlib.c
// ============================================================================

#include <stdint.h>
#include <string.h>

// SHA-NI/SSE gibt es nur auf x86. Auf anderen Architekturen (z. B. ARM/
// Raspberry Pi) wird ausschliesslich der portable skalare Pfad kompiliert.
#if defined(__x86_64__) || defined(__i386__)
#define MINER_X86 1
#include <immintrin.h>
#else
#define MINER_X86 0
#endif

static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static const uint32_t H0[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                             0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define BS0(x) (ROR(x,2)^ROR(x,13)^ROR(x,22))
#define BS1(x) (ROR(x,6)^ROR(x,11)^ROR(x,25))
#define ss0(x) (ROR(x,7)^ROR(x,18)^((x)>>3))
#define ss1(x) (ROR(x,17)^ROR(x,19)^((x)>>10))
#define CH(x,y,z)  (((x)&(y))^(~(x)&(z)))
#define MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))

// ---- skalare Kompression ----
static void compress_scalar(uint32_t st[8], const uint8_t blk[64]){
    uint32_t w[64],a,b,c,d,e,f,g,h,t1,t2;
    for(int i=0;i<16;i++)
        w[i]=(uint32_t)blk[4*i]<<24|(uint32_t)blk[4*i+1]<<16|(uint32_t)blk[4*i+2]<<8|blk[4*i+3];
    for(int i=16;i<64;i++) w[i]=ss1(w[i-2])+w[i-7]+ss0(w[i-15])+w[i-16];
    a=st[0];b=st[1];c=st[2];d=st[3];e=st[4];f=st[5];g=st[6];h=st[7];
    for(int i=0;i<64;i++){
        t1=h+BS1(e)+CH(e,f,g)+K[i]+w[i]; t2=BS0(a)+MAJ(a,b,c);
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;st[4]+=e;st[5]+=f;st[6]+=g;st[7]+=h;
}

// ---- SHA-NI Kompression (nur x86) ----
#if MINER_X86
__attribute__((target("sha,sse4.1")))
static void compress_ni(uint32_t st[8], const uint8_t data[64]){
    __m128i S0v,S1v,ABEF,CDGH,MSG,TMP,MSG0,MSG1,MSG2,MSG3;
    const __m128i MASK=_mm_set_epi64x(0x0c0d0e0f08090a0bULL,0x0405060700010203ULL);
    TMP=_mm_loadu_si128((const __m128i*)&st[0]); S1v=_mm_loadu_si128((const __m128i*)&st[4]);
    TMP=_mm_shuffle_epi32(TMP,0xB1); S1v=_mm_shuffle_epi32(S1v,0x1B);
    ABEF=_mm_alignr_epi8(TMP,S1v,8); CDGH=_mm_blend_epi16(S1v,TMP,0xF0);
    S0v=ABEF; S1v=CDGH;
#define RND2(M,i) MSG=_mm_add_epi32(M,_mm_set_epi64x(((long long)K[4*(i)+3]<<32)|K[4*(i)+2],((long long)K[4*(i)+1]<<32)|K[4*(i)])); \
    CDGH=_mm_sha256rnds2_epu32(CDGH,ABEF,MSG); MSG=_mm_shuffle_epi32(MSG,0x0E); \
    ABEF=_mm_sha256rnds2_epu32(ABEF,CDGH,MSG);
    MSG0=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+ 0)),MASK);
    MSG1=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+16)),MASK);
    MSG2=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+32)),MASK);
    MSG3=_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data+48)),MASK);
    RND2(MSG0,0) RND2(MSG1,1) RND2(MSG2,2) RND2(MSG3,3)
    for(int i=4;i<16;i+=4){
        MSG0=_mm_sha256msg1_epu32(MSG0,MSG1);MSG0=_mm_add_epi32(MSG0,_mm_alignr_epi8(MSG3,MSG2,4));MSG0=_mm_sha256msg2_epu32(MSG0,MSG3);RND2(MSG0,i)
        MSG1=_mm_sha256msg1_epu32(MSG1,MSG2);MSG1=_mm_add_epi32(MSG1,_mm_alignr_epi8(MSG0,MSG3,4));MSG1=_mm_sha256msg2_epu32(MSG1,MSG0);RND2(MSG1,i+1)
        MSG2=_mm_sha256msg1_epu32(MSG2,MSG3);MSG2=_mm_add_epi32(MSG2,_mm_alignr_epi8(MSG1,MSG0,4));MSG2=_mm_sha256msg2_epu32(MSG2,MSG1);RND2(MSG2,i+2)
        MSG3=_mm_sha256msg1_epu32(MSG3,MSG0);MSG3=_mm_add_epi32(MSG3,_mm_alignr_epi8(MSG2,MSG1,4));MSG3=_mm_sha256msg2_epu32(MSG3,MSG2);RND2(MSG3,i+3)
    }
#undef RND2
    ABEF=_mm_add_epi32(ABEF,S0v); CDGH=_mm_add_epi32(CDGH,S1v);
    TMP=_mm_shuffle_epi32(ABEF,0x1B); CDGH=_mm_shuffle_epi32(CDGH,0xB1);
    _mm_storeu_si128((__m128i*)&st[0],_mm_blend_epi16(TMP,CDGH,0xF0));
    _mm_storeu_si128((__m128i*)&st[4],_mm_alignr_epi8(CDGH,TMP,8));
}
#endif // MINER_X86

// Funktionszeiger, in miner_init() gesetzt
static void (*compress_fn)(uint32_t[8], const uint8_t[64]) = compress_scalar;
static int g_have_ni = 0;

// SHA-NI per Funktionstest erkennen (robust auch in VMs, wo CPUID-Flag fehlt).
// Rueckgabe: 1 wenn SHA-NI aktiv, 0 wenn Fallback.
int miner_init(void){
#if MINER_X86
    // SHA-NI nur nutzen, wenn die CPU es laut CPUID wirklich kann — sonst wuerde
    // die Instruktion eine SIGILL ausloesen. __builtin_cpu_supports deckt das ab.
    if(__builtin_cpu_supports("sha") && __builtin_cpu_supports("sse4.1")){
        uint8_t blk[64]; memset(blk,0,64);
        blk[0]='a';blk[1]='b';blk[2]='c';blk[3]=0x80; blk[63]=0x18;
        uint32_t st[8]; memcpy(st,H0,32);
        compress_ni(st,blk);
        if(st[0]==0xba7816bf){ compress_fn=compress_ni; g_have_ni=1; return 1; }
    }
#endif
    compress_fn=compress_scalar; g_have_ni=0; return 0;
}

// Midstate aus den ersten 64 Header-Bytes berechnen (nonce-unabhaengig).
// hdr64: Zeiger auf die ersten 64 Bytes des 80-Byte-Headers.
// out_mid: 8 uint32 (Zustand nach Chunk 1).
void miner_midstate(const uint8_t *hdr64, uint32_t *out_mid){
    memcpy(out_mid,H0,32);
    compress_fn(out_mid,hdr64);
}

// Voller SHA-256d aus Midstate + 16-Byte-Tail (letzte 4 Bytes = Nonce).
// Schreibt 32-Byte-Hash (big-endian SHA-Ausgabe) nach out32.
static inline void hash_one(const uint32_t mid[8], const uint8_t tail[16],
                            uint32_t nonce, uint8_t out32[32]){
    uint8_t blk[64]; memset(blk,0,64); memcpy(blk,tail,16);
    blk[12]=nonce; blk[13]=nonce>>8; blk[14]=nonce>>16; blk[15]=nonce>>24;
    blk[16]=0x80; blk[62]=0x02; blk[63]=0x80;
    uint32_t st[8]; memcpy(st,mid,32);
    compress_fn(st,blk);
    uint8_t m[64]; memset(m,0,64);
    for(int i=0;i<8;i++){ m[4*i]=st[i]>>24; m[4*i+1]=st[i]>>16; m[4*i+2]=st[i]>>8; m[4*i+3]=st[i]; }
    m[32]=0x80; m[62]=0x01;
    uint32_t st2[8]; memcpy(st2,H0,32);
    compress_fn(st2,m);
    for(int i=0;i<8;i++){ out32[4*i]=st2[i]>>24; out32[4*i+1]=st2[i]>>16; out32[4*i+2]=st2[i]>>8; out32[4*i+3]=st2[i]; }
}

// Vergleich: ist hash (als 256-bit little-endian Zahl) <= target?
// Beide als 32-Byte big-endian SHA-Ausgabe. Vergleich vom MSB der LE-Zahl
// (= letztes SHA-Byte) abwaerts.
static inline int le_leq(const uint8_t h[32], const uint8_t t[32]){
    for(int i=31;i>=0;i--){
        if(h[i]<t[i]) return 1;
        if(h[i]>t[i]) return 0;
    }
    return 1;
}

// ---- Der Hotpath fuer Python ----
// Durchsucht Nonces start, start+stride, start+2*stride, ... fuer bis zu
// 'count' Versuche. target32 = 32-Byte big-endian Zielwert.
// Bei Treffer: schreibt Gewinner-Nonce nach *found_nonce, gibt 1 zurueck.
// Kein Treffer: gibt 0 zurueck. *hashes_done zaehlt tatsaechlich gerechnete Hashes.
// Zusaetzlich: *best_zeros = meiste gesehene fuehrende Nullbits (fuer Anzeige).
int miner_search(const uint32_t *mid, const uint8_t *tail,
                 const uint8_t *target32,
                 uint32_t start, uint32_t stride, uint64_t count,
                 uint32_t *found_nonce, uint64_t *hashes_done,
                 int *best_zeros){
    uint8_t out[32];
    uint64_t done=0;
    int best=*best_zeros;
    uint64_t n=start;
    for(uint64_t i=0;i<count;i++){
        hash_one(mid,tail,(uint32_t)n,out);
        done++;
        // fuehrende Nullbits der LE-Zahl = fuehrende Nullbytes/-bits ab out[31]
        int zeros=0;
        for(int b=31;b>=0;b--){
            if(out[b]==0){ zeros+=8; continue; }
            uint8_t v=out[b]; while((v&0x80)==0){ zeros++; v<<=1; } break;
        }
        if(zeros>best) best=zeros;
        if(le_leq(out,target32)){
            *found_nonce=(uint32_t)n; *hashes_done=done; *best_zeros=best;
            return 1;
        }
        n+=stride;
        if(n>0xffffffffULL) break;
    }
    *hashes_done=done; *best_zeros=best;
    return 0;
}

// Genesis-Selbsttest: gibt 1 zurueck wenn die Library korrekt rechnet.
int miner_selftest(void){
    // Genesis-Header
    static const uint8_t G[80]={
    0x01,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0x3b,0xa3,0xed,0xfd,0x7a,0x7b,0x12,0xb2,0x7a,0xc7,0x2c,0x3e,0x67,0x76,0x8f,0x61,
    0x7f,0xc8,0x1b,0xc3,0x88,0x8a,0x51,0x32,0x3a,0x9f,0xb8,0xaa,0x4b,0x1e,0x5e,0x4a,
    0x29,0xab,0x5f,0x49, 0xff,0xff,0x00,0x1d, 0x1d,0xac,0x2b,0x7c};
    uint32_t mid[8]; miner_midstate(G,mid);
    uint8_t tail[16]; memcpy(tail,G+64,16);
    uint8_t out[32];
    hash_one(mid,tail,0x7c2bac1d,out);
    // Genesis-Hash (Bitcoin-Anzeige) beginnt mit vielen Nullen. Da die Anzeige
    // byte-reversed ist, stehen diese Nullen in der SHA-Ausgabe am ENDE:
    // out[31]=out[30]=out[29]=out[28]=0x00.
    return (out[31]==0 && out[30]==0 && out[29]==0 && out[28]==0);
}

int miner_have_ni(void){ return g_have_ni; }
