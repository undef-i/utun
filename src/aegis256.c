#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(__aarch64__)
#define AG_LIBAEGIS 1
#include "aegis.h"
#include "aegis256.h"
#include <sys/auxv.h>
static bool ag_lib;
#endif
#define AG_KEY_SZ 32
#define AG_NONCE_SZ 32
#define AG_MAC_SZ 32
static int
verify32 (const uint8_t *a, const uint8_t *b)
{
  uint8_t d = 0;
  for (int i = 0; i < 16; i++)
    d |= a[i] ^ b[i];
  return d ? -1 : 0;
}
typedef struct
{
  uint8_t b[16];
} AgBlk;
typedef struct
{
  AgBlk s[6];
} AgSt;

static uint8_t ag_sbox[256];
static uint32_t ag_te[4][256];
static bool ag_sbox_ok;
#if defined(__x86_64__)
static bool ag_hw, ag_avx_hw;
#endif
#if defined(__x86_64__)
static bool ag_vaes, ag_vaes512;
#endif
#if defined(__x86_64__)
#endif

static uint8_t
ag_xtime (uint8_t x)
{
  return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static uint8_t
ag_gmul (uint8_t a, uint8_t b)
{
  uint8_t p = 0;
  for (int i = 0; i < 8; i++)
    {
      if (b & 1)
        p ^= a;
      a = ag_xtime (a);
      b >>= 1;
    }
  return p;
}

static void
ag_sbox_init (void)
{
  if (ag_sbox_ok)
    return;
  for (int i = 0; i < 256; i++)
    {
      uint8_t inv = 0;
      if (i != 0)
        {
          uint8_t r = 1, base = (uint8_t)i;
          int e = 254;
          while (e)
            {
              if (e & 1)
                r = ag_gmul (r, base);
              base = ag_gmul (base, base);
              e >>= 1;
            }
          inv = r;
        }
      uint8_t v = inv;
      v ^= (uint8_t)((inv << 1) | (inv >> 7));
      v ^= (uint8_t)((inv << 2) | (inv >> 6));
      v ^= (uint8_t)((inv << 3) | (inv >> 5));
      v ^= (uint8_t)((inv << 4) | (inv >> 4));
      ag_sbox[i] = (uint8_t)(v ^ 0x63);
    }
  for (int i = 0; i < 256; i++)
    {
      uint8_t a = ag_sbox[i], x = ag_xtime (a), y = (uint8_t)(x ^ a);
      ag_te[0][i] = (uint32_t)x | (uint32_t)a << 8 | (uint32_t)a << 16
                    | (uint32_t)y << 24;
      ag_te[1][i] = (uint32_t)y | (uint32_t)x << 8 | (uint32_t)a << 16
                    | (uint32_t)a << 24;
      ag_te[2][i] = (uint32_t)a | (uint32_t)y << 8 | (uint32_t)x << 16
                    | (uint32_t)a << 24;
      ag_te[3][i] = (uint32_t)a | (uint32_t)a << 8 | (uint32_t)y << 16
                    | (uint32_t)x << 24;
    }
  ag_sbox_ok = true;
}

static void
ag_rnd_soft (uint8_t out[16], const uint8_t in[16], const uint8_t k[16])
{
  for (int c = 0; c < 4; c++)
    {
      uint32_t v = ag_te[0][in[4 * c]] ^ ag_te[1][in[4 * ((c + 1) & 3) + 1]]
                   ^ ag_te[2][in[4 * ((c + 2) & 3) + 2]]
                   ^ ag_te[3][in[4 * ((c + 3) & 3) + 3]];
      uint32_t kw;
      memcpy (&kw, k + 4 * c, 4);
      v ^= kw;
      memcpy (out + 4 * c, &v, 4);
    }
}

#if defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
static bool
ag_cpuid_aesni (void)
{
  unsigned int a, b, c, d;
  if (!__get_cpuid (1, &a, &b, &c, &d))
    return false;
  return (c & bit_AES) != 0;
}
#endif

static void
ag_rnd (uint8_t out[16], const uint8_t in[16], const uint8_t k[16])
{
  ag_rnd_soft (out, in, k);
}

static void
ag_xor (AgBlk *o, const AgBlk *a, const AgBlk *b)
{
  uint64_t x, y;
  memcpy (&x, a->b, 8);
  memcpy (&y, b->b, 8);
  x ^= y;
  memcpy (o->b, &x, 8);
  memcpy (&x, a->b + 8, 8);
  memcpy (&y, b->b + 8, 8);
  x ^= y;
  memcpy (o->b + 8, &x, 8);
}

static void
ag_upd (AgSt *st, const AgBlk *d)
{
  AgBlk tmp = st->s[5];
  ag_rnd (st->s[5].b, st->s[4].b, st->s[5].b);
  ag_rnd (st->s[4].b, st->s[3].b, st->s[4].b);
  ag_rnd (st->s[3].b, st->s[2].b, st->s[3].b);
  ag_rnd (st->s[2].b, st->s[1].b, st->s[2].b);
  ag_rnd (st->s[1].b, st->s[0].b, st->s[1].b);
  ag_rnd (tmp.b, tmp.b, st->s[0].b);
  ag_xor (&st->s[0], &tmp, d);
}

static void
ag_init (AgSt *st, const uint8_t key[AG_KEY_SZ],
         const uint8_t nonce[AG_NONCE_SZ])
{
  static const uint8_t c0_[16]
      = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d,
          0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16]
      = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1,
          0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };
  AgBlk c0, c1, k0, k1, n0, n1, k0n0, k1n1;
  memcpy (c0.b, c0_, 16);
  memcpy (c1.b, c1_, 16);
  memcpy (k0.b, key, 16);
  memcpy (k1.b, key + 16, 16);
  memcpy (n0.b, nonce, 16);
  memcpy (n1.b, nonce + 16, 16);
  ag_xor (&k0n0, &k0, &n0);
  ag_xor (&k1n1, &k1, &n1);
  st->s[0] = k0n0;
  st->s[1] = k1n1;
  st->s[2] = c1;
  st->s[3] = c0;
  ag_xor (&st->s[4], &k0, &c0);
  ag_xor (&st->s[5], &k1, &c1);
  for (int i = 0; i < 4; i++)
    {
      ag_upd (st, &k0);
      ag_upd (st, &k1);
      ag_upd (st, &k0n0);
      ag_upd (st, &k1n1);
    }
}

static void
ag_absorb (AgSt *st, const uint8_t *src)
{
  AgBlk m;
  memcpy (m.b, src, 16);
  ag_upd (st, &m);
}

static void
ag_absorb_ad (AgSt *st, const uint8_t *ad, size_t ad_len)
{
  size_t i = 0;
  for (; i + 32 <= ad_len; i += 32)
    {
      ag_absorb (st, ad + i);
      ag_absorb (st, ad + i + 16);
    }
  for (; i + 16 <= ad_len; i += 16)
    ag_absorb (st, ad + i);
  if (ad_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ad + i, ad_len % 16);
      ag_absorb (st, pad);
    }
}

static void
ag_ks (const AgSt *st, AgBlk *o)
{
  for (int i = 0; i < 16; i += 8)
    {
      uint64_t a, b, c, d, e;
      memcpy (&a, st->s[5].b + i, 8);
      memcpy (&b, st->s[4].b + i, 8);
      memcpy (&c, st->s[1].b + i, 8);
      memcpy (&d, st->s[2].b + i, 8);
      memcpy (&e, st->s[3].b + i, 8);
      a ^= b ^ c ^ (d & e);
      memcpy (o->b + i, &a, 8);
    }
}

static void
ag_mac (AgSt *st, uint8_t mac[AG_MAC_SZ], uint64_t ad_len, uint64_t m_len)
{
  AgBlk tmp;
  uint64_t ab = ad_len << 3, mb = m_len << 3;
  for (int i = 0; i < 8; i++)
    {
      tmp.b[i] = (uint8_t)(ab >> (8 * i));
      tmp.b[8 + i] = (uint8_t)(mb >> (8 * i));
    }
  ag_xor (&tmp, &tmp, &st->s[3]);
  for (int i = 0; i < 7; i++)
    ag_upd (st, &tmp);
  AgBlk t = st->s[0];
  ag_xor (&t, &t, &st->s[1]);
  ag_xor (&t, &t, &st->s[2]);
  memcpy (mac, t.b, 16);
  t = st->s[3];
  ag_xor (&t, &t, &st->s[4]);
  ag_xor (&t, &t, &st->s[5]);
  memcpy (mac + 16, t.b, 16);
}

static void
ag_enc_soft (uint8_t *ct, uint8_t mac[AG_MAC_SZ], const uint8_t *pt,
             size_t pt_len, const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ], const uint8_t key[AG_KEY_SZ])
{
  AgSt st;
  ag_init (&st, key, nonce);
  ag_absorb_ad (&st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= pt_len; i += 16)
    {
      AgBlk m, o;
      memcpy (m.b, pt + i, 16);
      ag_ks (&st, &o);
      ag_xor (&o, &o, &m);
      memcpy (ct + i, o.b, 16);
      ag_upd (&st, &m);
    }
  if (pt_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, pt + i, pt_len % 16);
      AgBlk m, o;
      memcpy (m.b, pad, 16);
      ag_ks (&st, &o);
      ag_xor (&o, &o, &m);
      memcpy (ct + i, o.b, pt_len % 16);
      ag_upd (&st, &m);
    }
  ag_mac (&st, mac, ad_len, pt_len);
}

static int
ag_dec_soft (uint8_t *pt, const uint8_t *ct, size_t ct_len,
             const uint8_t mac[AG_MAC_SZ], const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ], const uint8_t key[AG_KEY_SZ])
{
  AgSt st;
  ag_init (&st, key, nonce);
  ag_absorb_ad (&st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= ct_len; i += 16)
    {
      AgBlk cb, m, o;
      memcpy (cb.b, ct + i, 16);
      ag_ks (&st, &o);
      ag_xor (&m, &cb, &o);
      memcpy (pt + i, m.b, 16);
      ag_upd (&st, &m);
    }
  if (ct_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ct + i, ct_len % 16);
      AgBlk cb, m, o;
      memcpy (cb.b, pad, 16);
      ag_ks (&st, &o);
      ag_xor (&m, &cb, &o);
      memcpy (pt + i, m.b, ct_len % 16);
      memset (m.b + (ct_len % 16), 0, 16 - (ct_len % 16));
      ag_upd (&st, &m);
    }
  uint8_t calc[AG_MAC_SZ];
  ag_mac (&st, calc, ad_len, ct_len);
  if (verify32 (calc, mac) != 0)
    {
      memset (pt, 0, ct_len);
      return -1;
    }
  return 0;
}

#if defined(__x86_64__)
__attribute__ ((target ("aes"))) static inline void
agh_upd (__m128i st[6], __m128i d)
{
  __m128i tmp = st[5];
  st[5] = _mm_aesenc_si128 (st[4], st[5]);
  st[4] = _mm_aesenc_si128 (st[3], st[4]);
  st[3] = _mm_aesenc_si128 (st[2], st[3]);
  st[2] = _mm_aesenc_si128 (st[1], st[2]);
  st[1] = _mm_aesenc_si128 (st[0], st[1]);
  st[0] = _mm_xor_si128 (_mm_aesenc_si128 (tmp, st[0]), d);
}

__attribute__ ((target ("aes"))) static void
agh_init (__m128i st[6], const uint8_t key[AG_KEY_SZ],
          const uint8_t nonce[AG_NONCE_SZ])
{
  static const uint8_t c0_[16]
      = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d,
          0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16]
      = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1,
          0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };
  __m128i c0 = _mm_loadu_si128 ((const __m128i *)(const void *)c0_);
  __m128i c1 = _mm_loadu_si128 ((const __m128i *)(const void *)c1_);
  __m128i k0 = _mm_loadu_si128 ((const __m128i *)(const void *)key);
  __m128i k1 = _mm_loadu_si128 ((const __m128i *)(const void *)(key + 16));
  __m128i n0 = _mm_loadu_si128 ((const __m128i *)(const void *)nonce);
  __m128i n1 = _mm_loadu_si128 ((const __m128i *)(const void *)(nonce + 16));
  __m128i k0n0 = _mm_xor_si128 (k0, n0);
  __m128i k1n1 = _mm_xor_si128 (k1, n1);
  st[0] = k0n0;
  st[1] = k1n1;
  st[2] = c1;
  st[3] = c0;
  st[4] = _mm_xor_si128 (k0, c0);
  st[5] = _mm_xor_si128 (k1, c1);
  for (int i = 0; i < 4; i++)
    {
      agh_upd (st, k0);
      agh_upd (st, k1);
      agh_upd (st, k0n0);
      agh_upd (st, k1n1);
    }
}

__attribute__ ((target ("aes"))) static void
agh_absorb_ad (__m128i st[6], const uint8_t *ad, size_t ad_len)
{
  size_t i = 0;
  for (; i + 16 <= ad_len; i += 16)
    agh_upd (st, _mm_loadu_si128 ((const __m128i *)(const void *)(ad + i)));
  if (ad_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ad + i, ad_len % 16);
      agh_upd (st, _mm_loadu_si128 ((const __m128i *)(const void *)pad));
    }
}

__attribute__ ((target ("aes"))) static inline __m128i
agh_ks (const __m128i st[6])
{
  return _mm_xor_si128 (_mm_xor_si128 (_mm_xor_si128 (st[5], st[4]), st[1]),
                        _mm_and_si128 (st[2], st[3]));
}

__attribute__ ((target ("aes"))) static void
agh_mac (__m128i st[6], uint8_t mac[AG_MAC_SZ], uint64_t ad_len,
         uint64_t m_len)
{
  __m128i tmp
      = _mm_set_epi64x ((long long)(m_len << 3), (long long)(ad_len << 3));
  tmp = _mm_xor_si128 (tmp, st[3]);
  for (int i = 0; i < 7; i++)
    agh_upd (st, tmp);
  _mm_storeu_si128 ((__m128i *)(void *)mac,
                    _mm_xor_si128 (_mm_xor_si128 (st[2], st[1]), st[0]));
  _mm_storeu_si128 ((__m128i *)(void *)(mac + 16),
                    _mm_xor_si128 (_mm_xor_si128 (st[5], st[4]), st[3]));
}

__attribute__ ((target ("aes"))) static void
agh_enc_det (uint8_t *ct, uint8_t mac[AG_MAC_SZ], const uint8_t *pt,
             size_t pt_len, const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ], const uint8_t key[AG_KEY_SZ])
{
  __m128i st[6];
  agh_init (st, key, nonce);
  agh_absorb_ad (st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= pt_len; i += 16)
    {
      __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)(pt + i));
      _mm_storeu_si128 ((__m128i *)(void *)(ct + i),
                        _mm_xor_si128 (agh_ks (st), m));
      agh_upd (st, m);
    }
  if (pt_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, pt + i, pt_len % 16);
      __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
      __m128i o = _mm_xor_si128 (agh_ks (st), m);
      uint8_t out[16];
      _mm_storeu_si128 ((__m128i *)(void *)out, o);
      memcpy (ct + i, out, pt_len % 16);
      agh_upd (st, m);
    }
  agh_mac (st, mac, ad_len, pt_len);
}

__attribute__ ((target ("aes"))) static int
agh_dec_det (uint8_t *pt, const uint8_t *ct, size_t ct_len,
             const uint8_t mac[AG_MAC_SZ], const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ], const uint8_t key[AG_KEY_SZ])
{
  __m128i st[6];
  agh_init (st, key, nonce);
  agh_absorb_ad (st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= ct_len; i += 16)
    {
      __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)(ct + i));
      __m128i m = _mm_xor_si128 (cb, agh_ks (st));
      _mm_storeu_si128 ((__m128i *)(void *)(pt + i), m);
      agh_upd (st, m);
    }
  if (ct_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ct + i, ct_len % 16);
      __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
      __m128i m = _mm_xor_si128 (cb, agh_ks (st));
      uint8_t out[16];
      _mm_storeu_si128 ((__m128i *)(void *)out, m);
      memcpy (pt + i, out, ct_len % 16);
      for (size_t j = ct_len % 16; j < 16; j++)
        out[j] = 0;
      agh_upd (st, _mm_loadu_si128 ((const __m128i *)(const void *)out));
    }
  uint8_t calc[AG_MAC_SZ];
  agh_mac (st, calc, ad_len, ct_len);
  if (verify32 (calc, mac) != 0)
    {
      memset (pt, 0, ct_len);
      return -1;
    }
  return 0;
}
#endif

static void
ag_enc_det (uint8_t *ct, uint8_t mac[AG_MAC_SZ], const uint8_t *pt,
            size_t pt_len, const uint8_t *ad, size_t ad_len,
            const uint8_t nonce[AG_NONCE_SZ], const uint8_t key[AG_KEY_SZ])
{
#if defined(__x86_64__)
  if (ag_hw)
    {
      agh_enc_det (ct, mac, pt, pt_len, ad, ad_len, nonce, key);
      return;
    }
#elif defined(AG_LIBAEGIS)
  if (ag_lib)
    {
      aegis256_encrypt_detached (ct, mac, 32, pt, pt_len, ad, ad_len, nonce,
                                 key);
      return;
    }
#endif
  ag_enc_soft (ct, mac, pt, pt_len, ad, ad_len, nonce, key);
}

static int
ag_dec_det (uint8_t *pt, const uint8_t *ct, size_t ct_len,
            const uint8_t mac[AG_MAC_SZ], const uint8_t *ad, size_t ad_len,
            const uint8_t nonce[AG_NONCE_SZ], const uint8_t key[AG_KEY_SZ])
{
#if defined(__x86_64__)
  if (ag_hw)
    return agh_dec_det (pt, ct, ct_len, mac, ad, ad_len, nonce, key);
#elif defined(AG_LIBAEGIS)
  if (ag_lib)
    {
      aegis256_state st;
      uint8_t calc[32];
      aegis256_state_init (&st, ad, ad_len, nonce, key);
      if (aegis256_state_decrypt_update (&st, pt, ct, ct_len))
        return -1;
      aegis256_state_encrypt_final (&st, calc, 32);
      if (verify32 (calc, mac) != 0)
        {
          memset (pt, 0, ct_len);
          return -1;
        }
      return 0;
    }
#endif
  return ag_dec_soft (pt, ct, ct_len, mac, ad, ad_len, nonce, key);
}

void
ag256_init (void)
{
#if defined(__x86_64__)
  {
    unsigned int a, b, c, d;
    bool avx_ok = false;
    if (__get_cpuid (1, &a, &b, &c, &d) && (c & bit_OSXSAVE) && (c & bit_AVX))
      {
        unsigned int xlo, xhi;
        __asm__ volatile ("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
        avx_ok = (xlo & 0x6) == 0x6;
        if (avx_ok && __get_cpuid_count (7, 0, &a, &b, &c, &d)
            && (c & bit_VAES))
          {
            ag_vaes = true;
            ag_vaes512 = (b & bit_AVX512F) && (xlo & 0xe6) == 0xe6;
          }
      }
    ag_hw = ag_cpuid_aesni ();
    ag_avx_hw = ag_hw && avx_ok;
  }
#endif
  ag_sbox_init ();
#if defined(AG_LIBAEGIS)
  ag_lib = (getauxval (AT_HWCAP) & (1UL << 3)) != 0;
  if (ag_lib)
    aegis_init ();
#endif
}
void
ag256_enc (uint8_t *ct, uint8_t mac[32], const uint8_t *pt, size_t len,
           const uint8_t *ad, size_t ad_len, const uint8_t nonce[32],
           const uint8_t key[32])
{
  ag_enc_det (ct, mac, pt, len, ad, ad_len, nonce, key);
}
int
ag256_dec (uint8_t *pt, const uint8_t *ct, size_t len, const uint8_t mac[32],
           const uint8_t *ad, size_t ad_len, const uint8_t nonce[32],
           const uint8_t key[32])
{
  return ag_dec_det (pt, ct, len, mac, ad, ad_len, nonce, key);
}

#if defined(__x86_64__)
__attribute__ ((target ("aes,avx"))) static void
agh_enc4 (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4], size_t len,
          const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
          const uint8_t key[32])
{
  __m128i st[4][6];
  for (int k = 0; k < 4; k++)
    agh_init (st[k], key, nonce[k]);
  for (int k = 0; k < 4; k++)
    agh_absorb_ad (st[k], ad[k], ad_len);
  size_t i = 0;
  for (int p = 0; p < 2; p++)
    {
      __m128i a0 = st[2 * p][0], a1 = st[2 * p][1], a2 = st[2 * p][2],
              a3 = st[2 * p][3], a4 = st[2 * p][4], a5 = st[2 * p][5];
      __m128i b0 = st[2 * p + 1][0], b1 = st[2 * p + 1][1],
              b2 = st[2 * p + 1][2], b3 = st[2 * p + 1][3],
              b4 = st[2 * p + 1][4], b5 = st[2 * p + 1][5];
      for (i = 0; i + 16 <= len; i += 16)
        {
          __m128i m0 = _mm_loadu_si128 (
              (const __m128i *)(const void *)(pt[2 * p] + i));
          __m128i m1 = _mm_loadu_si128 (
              (const __m128i *)(const void *)(pt[2 * p + 1] + i));
          _mm_storeu_si128 (
              (__m128i *)(void *)(ct[2 * p] + i),
              _mm_xor_si128 (
                  _mm_xor_si128 (
                      a5, _mm_xor_si128 (
                              a4, _mm_xor_si128 (a1, _mm_and_si128 (a2, a3)))),
                  m0));
          _mm_storeu_si128 (
              (__m128i *)(void *)(ct[2 * p + 1] + i),
              _mm_xor_si128 (
                  _mm_xor_si128 (
                      b5, _mm_xor_si128 (
                              b4, _mm_xor_si128 (b1, _mm_and_si128 (b2, b3)))),
                  m1));
          __m128i t;
          t = a5;
          a5 = _mm_aesenc_si128 (a4, a5);
          a4 = _mm_aesenc_si128 (a3, a4);
          a3 = _mm_aesenc_si128 (a2, a3);
          a2 = _mm_aesenc_si128 (a1, a2);
          a1 = _mm_aesenc_si128 (a0, a1);
          a0 = _mm_xor_si128 (_mm_aesenc_si128 (t, a0), m0);
          t = b5;
          b5 = _mm_aesenc_si128 (b4, b5);
          b4 = _mm_aesenc_si128 (b3, b4);
          b3 = _mm_aesenc_si128 (b2, b3);
          b2 = _mm_aesenc_si128 (b1, b2);
          b1 = _mm_aesenc_si128 (b0, b1);
          b0 = _mm_xor_si128 (_mm_aesenc_si128 (t, b0), m1);
        }
      st[2 * p][0] = a0;
      st[2 * p][1] = a1;
      st[2 * p][2] = a2;
      st[2 * p][3] = a3;
      st[2 * p][4] = a4;
      st[2 * p][5] = a5;
      st[2 * p + 1][0] = b0;
      st[2 * p + 1][1] = b1;
      st[2 * p + 1][2] = b2;
      st[2 * p + 1][3] = b3;
      st[2 * p + 1][4] = b4;
      st[2 * p + 1][5] = b5;
    }
  if (len % 16)
    for (int k = 0; k < 4; k++)
      {
        uint8_t pad[16] = { 0 };
        memcpy (pad, pt[k] + i, len % 16);
        __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
        uint8_t out[16];
        _mm_storeu_si128 ((__m128i *)(void *)out,
                          _mm_xor_si128 (agh_ks (st[k]), m));
        memcpy (ct[k] + i, out, len % 16);
        agh_upd (st[k], m);
      }
  for (int k = 0; k < 4; k++)
    agh_mac (st[k], mac[k], ad_len, len);
}
__attribute__ ((target ("aes,avx"))) static void
agh_dec4 (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
          const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
          const uint8_t key[32], uint8_t *calc[4])
{
  __m128i st[4][6];
  for (int k = 0; k < 4; k++)
    agh_init (st[k], key, nonce[k]);
  for (int k = 0; k < 4; k++)
    agh_absorb_ad (st[k], ad[k], ad_len);
  size_t i = 0;
  for (int p = 0; p < 2; p++)
    {
      __m128i a0 = st[2 * p][0], a1 = st[2 * p][1], a2 = st[2 * p][2],
              a3 = st[2 * p][3], a4 = st[2 * p][4], a5 = st[2 * p][5];
      __m128i b0 = st[2 * p + 1][0], b1 = st[2 * p + 1][1],
              b2 = st[2 * p + 1][2], b3 = st[2 * p + 1][3],
              b4 = st[2 * p + 1][4], b5 = st[2 * p + 1][5];
      for (i = 0; i + 16 <= len; i += 16)
        {
          __m128i c0 = _mm_loadu_si128 (
              (const __m128i *)(const void *)(ct[2 * p] + i));
          __m128i c1 = _mm_loadu_si128 (
              (const __m128i *)(const void *)(ct[2 * p + 1] + i));
          __m128i m0 = _mm_xor_si128 (
              c0,
              _mm_xor_si128 (
                  a5, _mm_xor_si128 (
                          a4, _mm_xor_si128 (a1, _mm_and_si128 (a2, a3)))));
          __m128i m1 = _mm_xor_si128 (
              c1,
              _mm_xor_si128 (
                  b5, _mm_xor_si128 (
                          b4, _mm_xor_si128 (b1, _mm_and_si128 (b2, b3)))));
          _mm_storeu_si128 ((__m128i *)(void *)(pt[2 * p] + i), m0);
          _mm_storeu_si128 ((__m128i *)(void *)(pt[2 * p + 1] + i), m1);
          __m128i t;
          t = a5;
          a5 = _mm_aesenc_si128 (a4, a5);
          a4 = _mm_aesenc_si128 (a3, a4);
          a3 = _mm_aesenc_si128 (a2, a3);
          a2 = _mm_aesenc_si128 (a1, a2);
          a1 = _mm_aesenc_si128 (a0, a1);
          a0 = _mm_xor_si128 (_mm_aesenc_si128 (t, a0), m0);
          t = b5;
          b5 = _mm_aesenc_si128 (b4, b5);
          b4 = _mm_aesenc_si128 (b3, b4);
          b3 = _mm_aesenc_si128 (b2, b3);
          b2 = _mm_aesenc_si128 (b1, b2);
          b1 = _mm_aesenc_si128 (b0, b1);
          b0 = _mm_xor_si128 (_mm_aesenc_si128 (t, b0), m1);
        }
      st[2 * p][0] = a0;
      st[2 * p][1] = a1;
      st[2 * p][2] = a2;
      st[2 * p][3] = a3;
      st[2 * p][4] = a4;
      st[2 * p][5] = a5;
      st[2 * p + 1][0] = b0;
      st[2 * p + 1][1] = b1;
      st[2 * p + 1][2] = b2;
      st[2 * p + 1][3] = b3;
      st[2 * p + 1][4] = b4;
      st[2 * p + 1][5] = b5;
    }
  if (len % 16)
    for (int k = 0; k < 4; k++)
      {
        uint8_t pad[16] = { 0 };
        memcpy (pad, ct[k] + i, len % 16);
        __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
        __m128i m = _mm_xor_si128 (cb, agh_ks (st[k]));
        uint8_t out[16];
        _mm_storeu_si128 ((__m128i *)(void *)out, m);
        memcpy (pt[k] + i, out, len % 16);
        for (size_t j = len % 16; j < 16; j++)
          out[j] = 0;
        agh_upd (st[k], _mm_loadu_si128 ((const __m128i *)(const void *)out));
      }
  for (int k = 0; k < 4; k++)
    agh_mac (st[k], calc[k], ad_len, len);
}
#endif

static void
ag_enc4_soft (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4],
              size_t len, const uint8_t *ad[4], size_t ad_len,
              const uint8_t *nonce[4], const uint8_t key[32])
{
  AgSt st[4];
  for (int k = 0; k < 4; k++)
    {
      ag_init (&st[k], key, nonce[k]);
      ag_absorb_ad (&st[k], ad[k], ad_len);
    }
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    for (int k = 0; k < 4; k++)
      {
        AgBlk m, o;
        memcpy (m.b, pt[k] + i, 16);
        ag_ks (&st[k], &o);
        ag_xor (&o, &o, &m);
        memcpy (ct[k] + i, o.b, 16);
        ag_upd (&st[k], &m);
      }
  if (len % 16)
    for (int k = 0; k < 4; k++)
      {
        uint8_t pad[16] = { 0 };
        memcpy (pad, pt[k] + i, len % 16);
        AgBlk m, o;
        memcpy (m.b, pad, 16);
        ag_ks (&st[k], &o);
        ag_xor (&o, &o, &m);
        memcpy (ct[k] + i, o.b, len % 16);
        ag_upd (&st[k], &m);
      }
  for (int k = 0; k < 4; k++)
    ag_mac (&st[k], mac[k], ad_len, len);
}
static void
ag_dec4_soft (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
              const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
              const uint8_t key[32], uint8_t *calc[4])
{
  AgSt st[4];
  for (int k = 0; k < 4; k++)
    {
      ag_init (&st[k], key, nonce[k]);
      ag_absorb_ad (&st[k], ad[k], ad_len);
    }
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    for (int k = 0; k < 4; k++)
      {
        AgBlk cb, m, o;
        memcpy (cb.b, ct[k] + i, 16);
        ag_ks (&st[k], &o);
        ag_xor (&m, &cb, &o);
        memcpy (pt[k] + i, m.b, 16);
        ag_upd (&st[k], &m);
      }
  if (len % 16)
    for (int k = 0; k < 4; k++)
      {
        uint8_t pad[16] = { 0 };
        memcpy (pad, ct[k] + i, len % 16);
        AgBlk cb, m, o;
        memcpy (cb.b, pad, 16);
        ag_ks (&st[k], &o);
        ag_xor (&m, &cb, &o);
        memcpy (pt[k] + i, m.b, len % 16);
        memset (m.b + (len % 16), 0, 16 - (len % 16));
        ag_upd (&st[k], &m);
      }
  for (int k = 0; k < 4; k++)
    ag_mac (&st[k], calc[k], ad_len, len);
}
#if defined(__x86_64__)
__attribute__ ((target ("avx2,vaes"))) static __m256i
agv_pack (const uint8_t *a, const uint8_t *b)
{
  __m128i va = _mm_loadu_si128 ((const __m128i *)a);
  __m128i vb = _mm_loadu_si128 ((const __m128i *)b);
  return _mm256_inserti128_si256 (_mm256_castsi128_si256 (va), vb, 1);
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_unpack (__m256i x, uint8_t *a, uint8_t *b)
{
  _mm_storeu_si128 ((__m128i *)a, _mm256_castsi256_si128 (x));
  _mm_storeu_si128 ((__m128i *)b, _mm256_extracti128_si256 (x, 1));
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_upd (__m256i st[6], __m256i d)
{
  __m256i tmp = st[5];
  st[5] = _mm256_aesenc_epi128 (st[4], st[5]);
  st[4] = _mm256_aesenc_epi128 (st[3], st[4]);
  st[3] = _mm256_aesenc_epi128 (st[2], st[3]);
  st[2] = _mm256_aesenc_epi128 (st[1], st[2]);
  st[1] = _mm256_aesenc_epi128 (st[0], st[1]);
  st[0] = _mm256_xor_si256 (_mm256_aesenc_epi128 (tmp, st[0]), d);
}
__attribute__ ((target ("avx2,vaes"))) static __m256i
agv_ks (__m256i st[6])
{
  return _mm256_xor_si256 (
      st[5],
      _mm256_xor_si256 (
          st[4], _mm256_xor_si256 (st[1], _mm256_and_si256 (st[2], st[3]))));
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_init (__m256i st[6], const uint8_t key[32], const uint8_t *na,
          const uint8_t *nb)
{
  static const uint8_t c0_[16]
      = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d,
          0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16]
      = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1,
          0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };
  __m256i c0 = agv_pack (c0_, c0_), c1 = agv_pack (c1_, c1_);
  __m256i k0 = agv_pack (key, key), k1 = agv_pack (key + 16, key + 16);
  __m256i k0n0 = _mm256_xor_si256 (k0, agv_pack (na, nb));
  __m256i k1n1 = _mm256_xor_si256 (k1, agv_pack (na + 16, nb + 16));
  st[0] = k0n0;
  st[1] = k1n1;
  st[2] = c1;
  st[3] = c0;
  st[4] = _mm256_xor_si256 (k0, c0);
  st[5] = _mm256_xor_si256 (k1, c1);
  for (int i = 0; i < 4; i++)
    {
      agv_upd (st, k0);
      agv_upd (st, k1);
      agv_upd (st, k0n0);
      agv_upd (st, k1n1);
    }
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_ad (__m256i st[6], const uint8_t *aa, const uint8_t *ab, size_t ad_len)
{
  size_t i = 0;
  for (; i + 16 <= ad_len; i += 16)
    agv_upd (st, agv_pack (aa + i, ab + i));
  if (ad_len % 16)
    {
      uint8_t pa[16] = { 0 }, pb[16] = { 0 };
      memcpy (pa, aa + i, ad_len % 16);
      memcpy (pb, ab + i, ad_len % 16);
      agv_upd (st, agv_pack (pa, pb));
    }
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_mac (__m256i st[6], uint8_t *ma, uint8_t *mb, size_t ad_len, size_t len)
{
  uint8_t ta[16], tb[16];
  uint64_t ab = (uint64_t)ad_len << 3, mbv = (uint64_t)len << 3;
  for (int i = 0; i < 8; i++)
    {
      ta[i] = tb[i] = (uint8_t)(ab >> (8 * i));
      ta[8 + i] = tb[8 + i] = (uint8_t)(mbv >> (8 * i));
    }
  __m256i tmp = _mm256_xor_si256 (agv_pack (ta, tb), st[3]);
  for (int i = 0; i < 7; i++)
    agv_upd (st, tmp);
  agv_unpack (_mm256_xor_si256 (st[0], _mm256_xor_si256 (st[1], st[2])), ma,
              mb);
  agv_unpack (_mm256_xor_si256 (st[3], _mm256_xor_si256 (st[4], st[5])),
              ma + 16, mb + 16);
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_enc4 (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4], size_t len,
          const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
          const uint8_t key[32])
{
  __m256i st[2][6];
  agv_init (st[0], key, nonce[0], nonce[1]);
  agv_init (st[1], key, nonce[2], nonce[3]);
  agv_ad (st[0], ad[0], ad[1], ad_len);
  agv_ad (st[1], ad[2], ad[3], ad_len);
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    {
      __m256i m0 = agv_pack (pt[0] + i, pt[1] + i);
      __m256i m1 = agv_pack (pt[2] + i, pt[3] + i);
      agv_unpack (_mm256_xor_si256 (agv_ks (st[0]), m0), ct[0] + i, ct[1] + i);
      agv_unpack (_mm256_xor_si256 (agv_ks (st[1]), m1), ct[2] + i, ct[3] + i);
      agv_upd (st[0], m0);
      agv_upd (st[1], m1);
    }
  if (len % 16)
    {
      uint8_t pa[4][16] = { { 0 } }, out[4][16];
      for (int k = 0; k < 4; k++)
        memcpy (pa[k], pt[k] + i, len % 16);
      __m256i m0 = agv_pack (pa[0], pa[1]);
      __m256i m1 = agv_pack (pa[2], pa[3]);
      agv_unpack (_mm256_xor_si256 (agv_ks (st[0]), m0), out[0], out[1]);
      agv_unpack (_mm256_xor_si256 (agv_ks (st[1]), m1), out[2], out[3]);
      for (int k = 0; k < 4; k++)
        memcpy (ct[k] + i, out[k], len % 16);
      agv_upd (st[0], m0);
      agv_upd (st[1], m1);
    }
  agv_mac (st[0], mac[0], mac[1], ad_len, len);
  agv_mac (st[1], mac[2], mac[3], ad_len, len);
}
__attribute__ ((target ("avx2,vaes"))) static void
agv_dec4 (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
          const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
          const uint8_t key[32], uint8_t *calc[4])
{
  __m256i st[2][6];
  agv_init (st[0], key, nonce[0], nonce[1]);
  agv_init (st[1], key, nonce[2], nonce[3]);
  agv_ad (st[0], ad[0], ad[1], ad_len);
  agv_ad (st[1], ad[2], ad[3], ad_len);
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    {
      __m256i c0 = agv_pack (ct[0] + i, ct[1] + i);
      __m256i c1 = agv_pack (ct[2] + i, ct[3] + i);
      __m256i m0 = _mm256_xor_si256 (c0, agv_ks (st[0]));
      __m256i m1 = _mm256_xor_si256 (c1, agv_ks (st[1]));
      agv_unpack (m0, pt[0] + i, pt[1] + i);
      agv_unpack (m1, pt[2] + i, pt[3] + i);
      agv_upd (st[0], m0);
      agv_upd (st[1], m1);
    }
  if (len % 16)
    {
      uint8_t pa[4][16] = { { 0 } }, out[4][16];
      for (int k = 0; k < 4; k++)
        memcpy (pa[k], ct[k] + i, len % 16);
      __m256i c0 = agv_pack (pa[0], pa[1]);
      __m256i c1 = agv_pack (pa[2], pa[3]);
      __m256i m0 = _mm256_xor_si256 (c0, agv_ks (st[0]));
      __m256i m1 = _mm256_xor_si256 (c1, agv_ks (st[1]));
      agv_unpack (m0, out[0], out[1]);
      agv_unpack (m1, out[2], out[3]);
      for (int k = 0; k < 4; k++)
        {
          memcpy (pt[k] + i, out[k], len % 16);
          memset (out[k] + (len % 16), 0, 16 - (len % 16));
        }
      agv_upd (st[0], agv_pack (out[0], out[1]));
      agv_upd (st[1], agv_pack (out[2], out[3]));
    }
  agv_mac (st[0], calc[0], calc[1], ad_len, len);
  agv_mac (st[1], calc[2], calc[3], ad_len, len);
}
__attribute__ ((target ("avx512f,vaes"))) static __m512i
agw_pack (const uint8_t *a, const uint8_t *b, const uint8_t *c,
          const uint8_t *d)
{
  __m256i lo = _mm256_inserti128_si256 (
      _mm256_castsi128_si256 (_mm_loadu_si128 ((const __m128i *)a)),
      _mm_loadu_si128 ((const __m128i *)b), 1);
  __m256i hi = _mm256_inserti128_si256 (
      _mm256_castsi128_si256 (_mm_loadu_si128 ((const __m128i *)c)),
      _mm_loadu_si128 ((const __m128i *)d), 1);
  return _mm512_inserti64x4 (_mm512_castsi256_si512 (lo), hi, 1);
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_unpack (__m512i x, uint8_t *a, uint8_t *b, uint8_t *c, uint8_t *d)
{
  __m256i lo = _mm512_castsi512_si256 (x);
  __m256i hi = _mm512_extracti64x4_epi64 (x, 1);
  _mm_storeu_si128 ((__m128i *)a, _mm256_castsi256_si128 (lo));
  _mm_storeu_si128 ((__m128i *)b, _mm256_extracti128_si256 (lo, 1));
  _mm_storeu_si128 ((__m128i *)c, _mm256_castsi256_si128 (hi));
  _mm_storeu_si128 ((__m128i *)d, _mm256_extracti128_si256 (hi, 1));
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_upd (__m512i st[6], __m512i d)
{
  __m512i tmp = st[5];
  st[5] = _mm512_aesenc_epi128 (st[4], st[5]);
  st[4] = _mm512_aesenc_epi128 (st[3], st[4]);
  st[3] = _mm512_aesenc_epi128 (st[2], st[3]);
  st[2] = _mm512_aesenc_epi128 (st[1], st[2]);
  st[1] = _mm512_aesenc_epi128 (st[0], st[1]);
  st[0] = _mm512_xor_si512 (_mm512_aesenc_epi128 (tmp, st[0]), d);
}
__attribute__ ((target ("avx512f,vaes"))) static __m512i
agw_ks (__m512i st[6])
{
  return _mm512_xor_si512 (
      st[5],
      _mm512_xor_si512 (
          st[4], _mm512_xor_si512 (st[1], _mm512_and_si512 (st[2], st[3]))));
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_init (__m512i st[6], const uint8_t key[32], const uint8_t *nonce[4])
{
  static const uint8_t c0_[16]
      = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d,
          0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16]
      = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1,
          0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };
  __m512i c0 = agw_pack (c0_, c0_, c0_, c0_);
  __m512i c1 = agw_pack (c1_, c1_, c1_, c1_);
  __m512i k0 = agw_pack (key, key, key, key);
  __m512i k1 = agw_pack (key + 16, key + 16, key + 16, key + 16);
  __m512i k0n0 = _mm512_xor_si512 (
      k0, agw_pack (nonce[0], nonce[1], nonce[2], nonce[3]));
  __m512i k1n1
      = _mm512_xor_si512 (k1, agw_pack (nonce[0] + 16, nonce[1] + 16,
                                        nonce[2] + 16, nonce[3] + 16));
  st[0] = k0n0;
  st[1] = k1n1;
  st[2] = c1;
  st[3] = c0;
  st[4] = _mm512_xor_si512 (k0, c0);
  st[5] = _mm512_xor_si512 (k1, c1);
  for (int i = 0; i < 4; i++)
    {
      agw_upd (st, k0);
      agw_upd (st, k1);
      agw_upd (st, k0n0);
      agw_upd (st, k1n1);
    }
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_ad (__m512i st[6], const uint8_t *ad[4], size_t ad_len)
{
  size_t i = 0;
  for (; i + 16 <= ad_len; i += 16)
    agw_upd (st, agw_pack (ad[0] + i, ad[1] + i, ad[2] + i, ad[3] + i));
  if (ad_len % 16)
    {
      uint8_t pa[4][16] = { { 0 } };
      for (int k = 0; k < 4; k++)
        memcpy (pa[k], ad[k] + i, ad_len % 16);
      agw_upd (st, agw_pack (pa[0], pa[1], pa[2], pa[3]));
    }
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_mac (__m512i st[6], uint8_t *mac[4], size_t ad_len, size_t len)
{
  uint8_t ta[16];
  uint64_t ab = (uint64_t)ad_len << 3, mbv = (uint64_t)len << 3;
  for (int i = 0; i < 8; i++)
    {
      ta[i] = (uint8_t)(ab >> (8 * i));
      ta[8 + i] = (uint8_t)(mbv >> (8 * i));
    }
  __m512i tmp = _mm512_xor_si512 (agw_pack (ta, ta, ta, ta), st[3]);
  for (int i = 0; i < 7; i++)
    agw_upd (st, tmp);
  agw_unpack (_mm512_xor_si512 (st[0], _mm512_xor_si512 (st[1], st[2])),
              mac[0], mac[1], mac[2], mac[3]);
  agw_unpack (_mm512_xor_si512 (st[3], _mm512_xor_si512 (st[4], st[5])),
              mac[0] + 16, mac[1] + 16, mac[2] + 16, mac[3] + 16);
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_enc4 (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4], size_t len,
          const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
          const uint8_t key[32])
{
  __m512i st[6];
  agw_init (st, key, nonce);
  agw_ad (st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    {
      __m512i m = agw_pack (pt[0] + i, pt[1] + i, pt[2] + i, pt[3] + i);
      agw_unpack (_mm512_xor_si512 (agw_ks (st), m), ct[0] + i, ct[1] + i,
                  ct[2] + i, ct[3] + i);
      agw_upd (st, m);
    }
  if (len % 16)
    {
      uint8_t pa[4][16] = { { 0 } }, out[4][16];
      for (int k = 0; k < 4; k++)
        memcpy (pa[k], pt[k] + i, len % 16);
      __m512i m = agw_pack (pa[0], pa[1], pa[2], pa[3]);
      agw_unpack (_mm512_xor_si512 (agw_ks (st), m), out[0], out[1], out[2],
                  out[3]);
      for (int k = 0; k < 4; k++)
        memcpy (ct[k] + i, out[k], len % 16);
      agw_upd (st, m);
    }
  agw_mac (st, mac, ad_len, len);
}
__attribute__ ((target ("avx512f,vaes"))) static void
agw_dec4 (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
          const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
          const uint8_t key[32], uint8_t *calc[4])
{
  __m512i st[6];
  agw_init (st, key, nonce);
  agw_ad (st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    {
      __m512i c = agw_pack (ct[0] + i, ct[1] + i, ct[2] + i, ct[3] + i);
      __m512i m = _mm512_xor_si512 (c, agw_ks (st));
      agw_unpack (m, pt[0] + i, pt[1] + i, pt[2] + i, pt[3] + i);
      agw_upd (st, m);
    }
  if (len % 16)
    {
      uint8_t pa[4][16] = { { 0 } }, out[4][16];
      for (int k = 0; k < 4; k++)
        memcpy (pa[k], ct[k] + i, len % 16);
      __m512i c = agw_pack (pa[0], pa[1], pa[2], pa[3]);
      __m512i m = _mm512_xor_si512 (c, agw_ks (st));
      agw_unpack (m, out[0], out[1], out[2], out[3]);
      for (int k = 0; k < 4; k++)
        {
          memcpy (pt[k] + i, out[k], len % 16);
          memset (out[k] + (len % 16), 0, 16 - (len % 16));
        }
      agw_upd (st, agw_pack (out[0], out[1], out[2], out[3]));
    }
  agw_mac (st, calc, ad_len, len);
}

__attribute__ ((target ("aes"))) static void
agh_enc4_aes (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4],
              size_t len, const uint8_t *ad[4], size_t ad_len,
              const uint8_t *nonce[4], const uint8_t key[32])
{
  __m128i st[4][6];
  for (int k = 0; k < 4; k++)
    agh_init (st[k], key, nonce[k]);
  for (int k = 0; k < 4; k++)
    agh_absorb_ad (st[k], ad[k], ad_len);
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    for (int k = 0; k < 4; k++)
      {
        __m128i m
            = _mm_loadu_si128 ((const __m128i *)(const void *)(pt[k] + i));
        _mm_storeu_si128 ((__m128i *)(void *)(ct[k] + i),
                          _mm_xor_si128 (agh_ks (st[k]), m));
        agh_upd (st[k], m);
      }
  if (len % 16)
    for (int k = 0; k < 4; k++)
      {
        uint8_t pad[16] = { 0 };
        memcpy (pad, pt[k] + i, len % 16);
        __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
        uint8_t out[16];
        _mm_storeu_si128 ((__m128i *)(void *)out,
                          _mm_xor_si128 (agh_ks (st[k]), m));
        memcpy (ct[k] + i, out, len % 16);
        agh_upd (st[k], m);
      }
  for (int k = 0; k < 4; k++)
    agh_mac (st[k], mac[k], ad_len, len);
}
__attribute__ ((target ("aes"))) static void
agh_dec4_aes (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
              const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
              const uint8_t key[32], uint8_t *calc[4])
{
  __m128i st[4][6];
  for (int k = 0; k < 4; k++)
    agh_init (st[k], key, nonce[k]);
  for (int k = 0; k < 4; k++)
    agh_absorb_ad (st[k], ad[k], ad_len);
  size_t i = 0;
  for (; i + 16 <= len; i += 16)
    for (int k = 0; k < 4; k++)
      {
        __m128i cb
            = _mm_loadu_si128 ((const __m128i *)(const void *)(ct[k] + i));
        __m128i m = _mm_xor_si128 (cb, agh_ks (st[k]));
        _mm_storeu_si128 ((__m128i *)(void *)(pt[k] + i), m);
        agh_upd (st[k], m);
      }
  if (len % 16)
    for (int k = 0; k < 4; k++)
      {
        uint8_t pad[16] = { 0 };
        memcpy (pad, ct[k] + i, len % 16);
        __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
        __m128i m = _mm_xor_si128 (cb, agh_ks (st[k]));
        uint8_t out[16];
        _mm_storeu_si128 ((__m128i *)(void *)out, m);
        memcpy (pt[k] + i, out, len % 16);
        for (size_t j = len % 16; j < 16; j++)
          out[j] = 0;
        agh_upd (st[k], _mm_loadu_si128 ((const __m128i *)(const void *)out));
      }
  for (int k = 0; k < 4; k++)
    agh_mac (st[k], calc[k], ad_len, len);
}
#endif
void
ag256_enc4 (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4], size_t len,
            const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
            const uint8_t key[32])
{
#if defined(__x86_64__)
  if (ag_vaes512)
    {
      agw_enc4 (ct, mac, pt, len, ad, ad_len, nonce, key);
      return;
    }
  if (ag_vaes)
    {
      agv_enc4 (ct, mac, pt, len, ad, ad_len, nonce, key);
      return;
    }
  if (ag_avx_hw)
    {
      agh_enc4 (ct, mac, pt, len, ad, ad_len, nonce, key);
      return;
    }
  if (ag_hw)
    {
      agh_enc4_aes (ct, mac, pt, len, ad, ad_len, nonce, key);
      return;
    }
#endif
#if defined(AG_LIBAEGIS)
  if (ag_lib)
    {
      for (int k = 0; k < 4; k++)
        aegis256_encrypt_detached (ct[k], mac[k], 32, pt[k], len, ad[k],
                                   ad_len, nonce[k], key);
      return;
    }
#endif
  ag_enc4_soft (ct, mac, pt, len, ad, ad_len, nonce, key);
}
void
ag256_dec4 (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
            const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
            const uint8_t key[32], uint8_t *calc[4])
{
#if defined(__x86_64__)
  if (ag_vaes512)
    {
      agw_dec4 (pt, ct, len, ad, ad_len, nonce, key, calc);
      return;
    }
  if (ag_vaes)
    {
      agv_dec4 (pt, ct, len, ad, ad_len, nonce, key, calc);
      return;
    }
  if (ag_avx_hw)
    {
      agh_dec4 (pt, ct, len, ad, ad_len, nonce, key, calc);
      return;
    }
  if (ag_hw)
    {
      agh_dec4_aes (pt, ct, len, ad, ad_len, nonce, key, calc);
      return;
    }
#endif
#if defined(AG_LIBAEGIS)
  if (ag_lib)
    {
      for (int k = 0; k < 4; k++)
        {
          aegis256_state st;
          aegis256_state_init (&st, ad[k], ad_len, nonce[k], key);
          if (aegis256_state_decrypt_update (&st, pt[k], ct[k], len))
            memset (pt[k], 0, len);
          aegis256_state_encrypt_final (&st, calc[k], 32);
        }
      return;
    }
#endif
  ag_dec4_soft (pt, ct, len, ad, ad_len, nonce, key, calc);
}
