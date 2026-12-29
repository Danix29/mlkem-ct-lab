#ifndef MLKEM_CT_LAB_KYBERSLASH_H
#define MLKEM_CT_LAB_KYBERSLASH_H

#include <stddef.h>
#include <stdint.h>

#define KYBER_Q 3329u
#define KYBER_N 256u

/* Vulnerable textbook kernels (KyberSlash1/2 and branching FO select). */
uint16_t poly_tomsg_vuln(uint16_t t);
uint16_t poly_compress_d4_vuln(uint16_t u);
uint16_t poly_compress_d5_vuln(uint16_t u);
uint16_t poly_compress_d10_vuln(uint16_t u);
uint16_t poly_compress_d11_vuln(uint16_t u);
void leaky_fo_select(uint8_t out[32], const uint8_t k_prime[32], const uint8_t k_bar[32],
                     const uint8_t c[1088], const uint8_t c_prime[1088]);

/* Constant-time Barrett multiply-shift kernels (zero division instructions). */
uint16_t poly_tomsg_ct(uint16_t t);
uint16_t poly_compress_d4_ct(uint16_t u);
uint16_t poly_compress_d5_ct(uint16_t u);
uint16_t poly_compress_d10_ct(uint16_t u);
uint16_t poly_compress_d11_ct(uint16_t u);
uint8_t ct_verify_1088(const uint8_t a[1088], const uint8_t b[1088]);
void ct_fo_select(uint8_t out[32], const uint8_t k_prime[32], const uint8_t k_bar[32],
                  const uint8_t c[1088], const uint8_t c_prime[1088]);

/* Compiled Rust libmlkem_ct.a FFI symbols. */
int32_t mlkem768_keygen_internal(const uint8_t d[32], const uint8_t z[32],
                                 uint8_t ek_out[1184], uint8_t dk_out[2400]);
int32_t mlkem768_encaps_internal(const uint8_t ek[1184], const uint8_t m[32],
                                 uint8_t ct_out[1088], uint8_t ss_out[32]);
int32_t mlkem768_decaps(const uint8_t dk[2400], const uint8_t ct[1088],
                        uint8_t ss_out[32]);

#endif
