/* Textbook KyberSlash1/2 division-by-3329 kernels and branching FO select.
 * INTENTIONALLY VULNERABLE — for assembly audit, Valgrind/TIMECOP, and dudect testing only.
 */
#include "kyberslash.h"
#include <string.h>

uint16_t poly_tomsg_vuln(uint16_t t) {
    /* KyberSlash1: secret-dependent numerator divided by public constant KYBER_Q. */
    return (uint16_t)(((((uint32_t)t << 1) + KYBER_Q / 2u) / KYBER_Q) & 1u);
}

uint16_t poly_compress_d4_vuln(uint16_t u) {
    /* KyberSlash2 (d = 4). */
    return (uint16_t)(((((uint32_t)u << 4) + KYBER_Q / 2u) / KYBER_Q) & 0x0fu);
}

uint16_t poly_compress_d5_vuln(uint16_t u) {
    /* KyberSlash2 (d = 5). */
    return (uint16_t)(((((uint32_t)u << 5) + KYBER_Q / 2u) / KYBER_Q) & 0x1fu);
}

uint16_t poly_compress_d10_vuln(uint16_t u) {
    /* KyberSlash2 (d = 10). */
    return (uint16_t)(((((uint32_t)u << 10) + KYBER_Q / 2u) / KYBER_Q) & 0x3ffu);
}

uint16_t poly_compress_d11_vuln(uint16_t u) {
    /* KyberSlash2 (d = 11). */
    return (uint16_t)(((((uint32_t)u << 11) + KYBER_Q / 2u) / KYBER_Q) & 0x7ffu);
}

void leaky_fo_select(uint8_t out[32], const uint8_t k_prime[32], const uint8_t k_bar[32],
                     const uint8_t c[1088], const uint8_t c_prime[1088]) {
    /* Early-exit byte comparison + secret-dependent branch (negative control). */
    int equal = 1;
    for (size_t i = 0; i < 1088; i++) {
        if (c[i] != c_prime[i]) {
            equal = 0;
            break;
        }
    }
    if (equal) {
        memcpy(out, k_prime, 32);
    } else {
        memcpy(out, k_bar, 32);
    }
}
