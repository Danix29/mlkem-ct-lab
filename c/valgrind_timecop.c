/* TIMECOP-style dynamic binary taint harness using Valgrind memcheck.
 * Marks secret inputs as UNDEFINED and lets Valgrind flag any secret-dependent
 * branch or secret-dependent memory address in the compiled machine code.
 *
 * Modes:
 *   --leaky      negative control (MUST trigger Valgrind error exit code 42)
 *   --c-ct       C11 constant-time KyberSlash replacements & ct_fo_select (MUST exit 0)
 *   --rust-mlkem Compiled Rust libmlkem_ct.a mlkem768_decaps valid + rejected (MUST exit 0)
 */
#include "kyberslash.h"
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

static int test_leaky(void) {
    uint8_t c[1088], c_prime[1088], k1[32], k2[32], out[32];
    memset(c, 0x11, sizeof(c));
    memset(c_prime, 0x11, sizeof(c_prime));
    c_prime[500] = 0x22;
    memset(k1, 0xaa, sizeof(k1));
    memset(k2, 0xbb, sizeof(k2));

    VALGRIND_MAKE_MEM_UNDEFINED(c_prime, sizeof(c_prime));
    leaky_fo_select(out, k1, k2, c, c_prime);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    printf("leaky out[0]=0x%02x\n", out[0]);
    return 0;
}

static int test_c_ct(void) {
    /* First verify mathematical equivalence against exact integer division (untainted). */
    for (uint16_t x = 0; x < KYBER_Q; x++) {
        if (poly_tomsg_ct(x) != poly_tomsg_vuln(x) ||
            poly_compress_d4_ct(x) != poly_compress_d4_vuln(x) ||
            poly_compress_d5_ct(x) != poly_compress_d5_vuln(x) ||
            poly_compress_d10_ct(x) != poly_compress_d10_vuln(x) ||
            poly_compress_d11_ct(x) != poly_compress_d11_vuln(x)) {
            fprintf(stderr, "equivalence mismatch at x=%u\n", x);
            return 1;
        }
    }

    uint16_t acc = 0;
    for (uint16_t x = 0; x < KYBER_Q; x++) {
        uint16_t secret_u = x;
        VALGRIND_MAKE_MEM_UNDEFINED(&secret_u, sizeof(secret_u));
        acc ^= poly_tomsg_ct(secret_u);
        acc ^= poly_compress_d4_ct(secret_u);
        acc ^= poly_compress_d5_ct(secret_u);
        acc ^= poly_compress_d10_ct(secret_u);
        acc ^= poly_compress_d11_ct(secret_u);
    }

    uint8_t c[1088], c_prime[1088], k1[32], k2[32], out[32];
    memset(c, 0x11, sizeof(c));
    memset(c_prime, 0x11, sizeof(c_prime));
    c_prime[500] = 0x22;
    memset(k1, 0xaa, sizeof(k1));
    memset(k2, 0xbb, sizeof(k2));

    VALGRIND_MAKE_MEM_UNDEFINED(c_prime, sizeof(c_prime));
    VALGRIND_MAKE_MEM_UNDEFINED(k1, sizeof(k1));
    VALGRIND_MAKE_MEM_UNDEFINED(k2, sizeof(k2));
    ct_fo_select(out, k1, k2, c, c_prime);

    VALGRIND_MAKE_MEM_DEFINED(&acc, sizeof(acc));
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    printf("c-ct acc=%u out[0]=0x%02x\n", acc, out[0]);
    return 0;
}

static int test_rust_mlkem(void) {
    uint8_t d[32], z[32], m[32];
    uint8_t ek[1184], dk[2400], ct[1088], ct_bad[1088], ss1[32], ss2[32], ss_rej[32];
    memset(d, 0x12, sizeof(d));
    memset(z, 0x34, sizeof(z));
    memset(m, 0x56, sizeof(m));

    if (mlkem768_keygen_internal(d, z, ek, dk) != 0) return 1;
    if (mlkem768_encaps_internal(ek, m, ct, ss1) != 0) return 1;
    memcpy(ct_bad, ct, sizeof(ct));
    ct_bad[123] ^= 0x01;

    /* Taint ONLY the secret portions of dk: dk_pke (0..1152) and z (2368..2400).
     * Public ek (1152..2336) and H(ek) (2336..2368) stay DEFINED per FIPS 203 §7.3 check. */
    VALGRIND_MAKE_MEM_UNDEFINED(dk, 1152);
    VALGRIND_MAKE_MEM_UNDEFINED(dk + 2368, 32);

    if (mlkem768_decaps(dk, ct, ss2) != 0) return 1;
    if (mlkem768_decaps(dk, ct_bad, ss_rej) != 0) return 1;

    VALGRIND_MAKE_MEM_DEFINED(ss2, sizeof(ss2));
    VALGRIND_MAKE_MEM_DEFINED(ss_rej, sizeof(ss_rej));
    if (memcmp(ss1, ss2, 32) != 0) {
        fprintf(stderr, "rust decaps mismatch\n");
        return 2;
    }
    if (memcmp(ss1, ss_rej, 32) == 0) {
        fprintf(stderr, "rust implicit rejection failed\n");
        return 3;
    }
    printf("rust-mlkem ok ss[0]=0x%02x rej[0]=0x%02x\n", ss2[0], ss_rej[0]);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <--leaky|--c-ct|--rust-mlkem>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--leaky") == 0) return test_leaky();
    if (strcmp(argv[1], "--c-ct") == 0) return test_c_ct();
    if (strcmp(argv[1], "--rust-mlkem") == 0) return test_rust_mlkem();
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
