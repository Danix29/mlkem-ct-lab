/* Constant-time Barrett multiply-shift replacements for KyberSlash1/2 and FO select.
 * Multiplier M = ceil(2^36 / 3329) = 20642679ULL is proven exact for all x in 0..3328
 * and all d in {1, 4, 5, 10, 11}, emitting zero div/idiv instructions across compilers/flags.
 */
#include "kyberslash.h"

#define COMPRESS_M 20642679ULL
#define COMPRESS_SHIFT 36u

static inline uint8_t barrier_u8(uint8_t v) {
    __asm__ __volatile__("" : "+r"(v));
    return v;
}

static inline uint16_t compress_ct(uint16_t u, unsigned d) {
    uint64_t num = ((uint64_t)u << d) + (KYBER_Q / 2u);
    uint64_t q_hat = (num * COMPRESS_M) >> COMPRESS_SHIFT;
    return (uint16_t)(q_hat & ((1ULL << d) - 1ULL));
}

uint16_t poly_tomsg_ct(uint16_t t) { return compress_ct(t, 1u); }
uint16_t poly_compress_d4_ct(uint16_t u) { return compress_ct(u, 4u); }
uint16_t poly_compress_d5_ct(uint16_t u) { return compress_ct(u, 5u); }
uint16_t poly_compress_d10_ct(uint16_t u) { return compress_ct(u, 10u); }
uint16_t poly_compress_d11_ct(uint16_t u) { return compress_ct(u, 11u); }

uint8_t ct_verify_1088(const uint8_t a[1088], const uint8_t b[1088]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < 1088; i++) {
        diff |= barrier_u8((uint8_t)(a[i] ^ b[i]));
    }
    uint32_t d = (uint32_t)barrier_u8(diff);
    uint8_t nonzero = (uint8_t)((d | (0u - d)) >> 31);
    uint8_t is_zero = barrier_u8((uint8_t)(nonzero ^ 1u));
    return (uint8_t)(0u - is_zero); /* 0xff if equal, 0x00 otherwise */
}

void ct_fo_select(uint8_t out[32], const uint8_t k_prime[32], const uint8_t k_bar[32],
                  const uint8_t c[1088], const uint8_t c_prime[1088]) {
    uint8_t mask = barrier_u8(ct_verify_1088(c, c_prime));
    uint8_t inv = barrier_u8((uint8_t)(~mask));
    for (size_t i = 0; i < 32; i++) {
        out[i] = (uint8_t)((barrier_u8(k_bar[i]) & inv) | (barrier_u8(k_prime[i]) & mask));
    }
}
