/* Serialized rdtsc + Welch's t-test (dudect-style) timing leakage benchmark.
 * Uses interleaved randomized class 0 vs class 1 measurements and 95th-percentile cropping.
 * Threshold: |t| > 4.5 indicates statistically significant timing leakage.
 */
#include "kyberslash.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline uint64_t rdtsc_begin(void) {
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t rdtsc_end(void) {
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc\n\tlfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

/* xorshift64* PRNG with fixed seed for reproducible class interleaving. */
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static inline uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545f4914f6cdd1dULL;
}

typedef struct {
    double n;
    double mean;
    double m2;
} welford_t;

static void welford_update(welford_t *w, double x) {
    w->n += 1.0;
    double delta = x - w->mean;
    w->mean += delta / w->n;
    double delta2 = x - w->mean;
    w->m2 += delta * delta2;
}

static double welch_t(const welford_t *a, const welford_t *b) {
    if (a->n < 2.0 || b->n < 2.0) return 0.0;
    double var_a = a->m2 / (a->n - 1.0);
    double var_b = b->m2 / (b->n - 1.0);
    double denom = sqrt(var_a / a->n + var_b / b->n);
    return denom > 0.0 ? (a->mean - b->mean) / denom : 0.0;
}

static int cmp_u64(const void *pa, const void *pb) {
    uint64_t a = *(const uint64_t *)pa;
    uint64_t b = *(const uint64_t *)pb;
    return (a > b) - (a < b);
}

static void report(const char *name, const char *cls0, const char *cls1,
                   size_t total, uint64_t *t0, size_t n0, uint64_t *t1, size_t n1) {
    /* 95th-percentile cropping across combined distribution (removes OS preemption spikes). */
    size_t combined_n = n0 + n1;
    uint64_t *all = (uint64_t *)malloc(combined_n * sizeof(uint64_t));
    memcpy(all, t0, n0 * sizeof(uint64_t));
    memcpy(all + n0, t1, n1 * sizeof(uint64_t));
    qsort(all, combined_n, sizeof(uint64_t), cmp_u64);
    uint64_t cap = all[(size_t)(combined_n * 0.95)];
    free(all);

    uint64_t *c0 = (uint64_t *)malloc(n0 * sizeof(uint64_t));
    uint64_t *c1 = (uint64_t *)malloc(n1 * sizeof(uint64_t));
    size_t m0 = 0, m1 = 0;
    welford_t w0 = {0}, w1 = {0};
    for (size_t i = 0; i < n0; i++) {
        if (t0[i] <= cap) {
            c0[m0++] = t0[i];
            welford_update(&w0, (double)t0[i]);
        }
    }
    for (size_t i = 0; i < n1; i++) {
        if (t1[i] <= cap) {
            c1[m1++] = t1[i];
            welford_update(&w1, (double)t1[i]);
        }
    }
    /* Nonparametric quantile shift (max |Q0(p) - Q1(p)| over deciles 0.1..0.9),
     * complementing parametric Welch's |t| (cf. SILENT, arXiv:2504.19821). */
    double max_decile_diff = 0.0;
    if (m0 > 0 && m1 > 0) {
        qsort(c0, m0, sizeof(uint64_t), cmp_u64);
        qsort(c1, m1, sizeof(uint64_t), cmp_u64);
        for (int d = 1; d <= 9; d++) {
            double q0 = (double)c0[(size_t)((m0 - 1) * (d / 10.0))];
            double q1 = (double)c1[(size_t)((m1 - 1) * (d / 10.0))];
            double diff = fabs(q0 - q1);
            if (diff > max_decile_diff) max_decile_diff = diff;
        }
    }
    free(c0);
    free(c1);

    double t_stat = welch_t(&w0, &w1);
    double abs_t = fabs(t_stat);
    printf("{\"name\":\"%s\",\"class0\":\"%s\",\"class1\":\"%s\","
           "\"samples_total\":%zu,\"mean0_cyc\":%.2f,\"mean1_cyc\":%.2f,"
           "\"welch_t\":%.3f,\"abs_t\":%.3f,\"max_decile_diff_cyc\":%.2f,"
           "\"leak_detected\":%s}\n",
           name, cls0, cls1, total, w0.mean, w1.mean, t_stat, abs_t, max_decile_diff,
           abs_t > 4.5 ? "true" : "false");
}

static volatile uint8_t sink_u8 = 0;
static volatile uint16_t sink_u16 = 0;

static void bench_leaky_fo(size_t total) {
    uint8_t c[1088], c0[1088], c1[1088], k1[32], k2[32], out[32];
    memset(c, 0x11, sizeof(c));
    memset(c0, 0x11, sizeof(c0));
    memset(c1, 0x11, sizeof(c1));
    c0[0] = 0x22;    /* mismatch at byte 0 (fast exit) */
    c1[1087] = 0x22; /* mismatch at byte 1087 (full scan) */
    memset(k1, 0xaa, sizeof(k1));
    memset(k2, 0xbb, sizeof(k2));

    uint64_t *t0 = (uint64_t *)malloc(total * sizeof(uint64_t));
    uint64_t *t1 = (uint64_t *)malloc(total * sizeof(uint64_t));
    size_t n0 = 0, n1 = 0;
    for (size_t i = 0; i < total; i++) {
        int cls = (int)(rng_next() & 1ULL);
        const uint8_t *cp = cls ? c1 : c0;
        uint64_t a = rdtsc_begin();
        leaky_fo_select(out, k1, k2, c, cp);
        uint64_t b = rdtsc_end();
        sink_u8 ^= out[0];
        if (i >= 500) {
            if (cls) t1[n1++] = b - a; else t0[n0++] = b - a;
        }
    }
    report("leaky_fo_select", "mismatch_idx_0", "mismatch_idx_1087", total, t0, n0, t1, n1);
    free(t0); free(t1);
}

static void bench_ct_fo(size_t total) {
    uint8_t c[1088], c0[1088], c1[1088], k1[32], k2[32], out[32];
    memset(c, 0x11, sizeof(c));
    memset(c0, 0x11, sizeof(c0));
    memset(c1, 0x11, sizeof(c1));
    c0[0] = 0x22;
    c1[1087] = 0x22;
    memset(k1, 0xaa, sizeof(k1));
    memset(k2, 0xbb, sizeof(k2));

    uint64_t *t0 = (uint64_t *)malloc(total * sizeof(uint64_t));
    uint64_t *t1 = (uint64_t *)malloc(total * sizeof(uint64_t));
    size_t n0 = 0, n1 = 0;
    for (size_t i = 0; i < total; i++) {
        int cls = (int)(rng_next() & 1ULL);
        const uint8_t *cp = cls ? c1 : c0;
        uint64_t a = rdtsc_begin();
        ct_fo_select(out, k1, k2, c, cp);
        uint64_t b = rdtsc_end();
        sink_u8 ^= out[0];
        if (i >= 500) {
            if (cls) t1[n1++] = b - a; else t0[n0++] = b - a;
        }
    }
    report("ct_fo_select", "mismatch_idx_0", "mismatch_idx_1087", total, t0, n0, t1, n1);
    free(t0); free(t1);
}

static void bench_compress(size_t total, int vuln) {
    uint64_t *t0 = (uint64_t *)malloc(total * sizeof(uint64_t));
    uint64_t *t1 = (uint64_t *)malloc(total * sizeof(uint64_t));
    size_t n0 = 0, n1 = 0;
    for (size_t i = 0; i < total; i++) {
        int cls = (int)(rng_next() & 1ULL);
        uint16_t u = cls ? 3320u : 2u; /* high vs low numerator */
        uint16_t acc = 0;
        uint64_t a = rdtsc_begin();
        for (int r = 0; r < 64; r++) {
            acc ^= vuln ? poly_compress_d4_vuln((uint16_t)(u + (r & 7)))
                        : poly_compress_d4_ct((uint16_t)(u + (r & 7)));
        }
        uint64_t b = rdtsc_end();
        sink_u16 ^= acc;
        if (i >= 500) {
            if (cls) t1[n1++] = b - a; else t0[n0++] = b - a;
        }
    }
    report(vuln ? "kyberslash2_d4_vuln_Os" : "poly_compress_d4_ct",
           "low_u", "high_u", total, t0, n0, t1, n1);
    free(t0); free(t1);
}

static void bench_rust_decaps(size_t total) {
    uint8_t d[32], z[32], m[32], ek[1184], dk[2400], ct_ok[1088], ct_bad[1088], ss[32];
    memset(d, 0x12, sizeof(d));
    memset(z, 0x34, sizeof(z));
    memset(m, 0x56, sizeof(m));
    if (mlkem768_keygen_internal(d, z, ek, dk) != 0) abort();
    if (mlkem768_encaps_internal(ek, m, ct_ok, ss) != 0) abort();
    memcpy(ct_bad, ct_ok, sizeof(ct_ok));
    ct_bad[0] ^= 0x01;

    uint64_t *t0 = (uint64_t *)malloc(total * sizeof(uint64_t));
    uint64_t *t1 = (uint64_t *)malloc(total * sizeof(uint64_t));
    size_t n0 = 0, n1 = 0;
    for (size_t i = 0; i < total; i++) {
        int cls = (int)(rng_next() & 1ULL);
        const uint8_t *ct = cls ? ct_bad : ct_ok;
        uint64_t a = rdtsc_begin();
        if (mlkem768_decaps(dk, ct, ss) != 0) abort();
        uint64_t b = rdtsc_end();
        sink_u8 ^= ss[0];
        if (i >= 200) {
            if (cls) t1[n1++] = b - a; else t0[n0++] = b - a;
        }
    }
    report("rust_mlkem768_decaps", "valid_ct", "corrupted_ct_reject", total, t0, n0, t1, n1);
    free(t0); free(t1);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <leaky-fo|ct-fo|vuln-div|ct-div|rust-decaps> [samples]\n", argv[0]);
        return 2;
    }
    size_t samples = argc >= 3 ? (size_t)strtoull(argv[2], NULL, 10) : 200000;
    if (strcmp(argv[1], "leaky-fo") == 0) bench_leaky_fo(samples);
    else if (strcmp(argv[1], "ct-fo") == 0) bench_ct_fo(samples);
    else if (strcmp(argv[1], "vuln-div") == 0) bench_compress(samples, 1);
    else if (strcmp(argv[1], "ct-div") == 0) bench_compress(samples, 0);
    else if (strcmp(argv[1], "rust-decaps") == 0) bench_rust_decaps(samples);
    else { fprintf(stderr, "unknown mode: %s\n", argv[1]); return 2; }
    return 0;
}
