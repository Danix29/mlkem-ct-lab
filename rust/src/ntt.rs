//! FIPS 203 Algorithms 9–12: incomplete 256-point NTT over R_q = Z_3329[X]/(X^256 + 1).
//!
//! Uses only branchless modular addition, subtraction, and Barrett multiplication.

use crate::ct::{barrett_reduce_u32, ct_csub_q};
use crate::params::{N, Q};

const fn bitrev7(x: u8) -> u8 {
    let mut v = x;
    let mut r = 0u8;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (v & 1);
        v >>= 1;
        i += 1;
    }
    r
}

const fn pow_mod_q(mut base: u32, mut exp: u32) -> u16 {
    let mut acc = 1u32;
    base %= Q as u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % (Q as u32);
        }
        base = (base * base) % (Q as u32);
        exp >>= 1;
    }
    acc as u16
}

const fn make_zetas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        out[i] = pow_mod_q(17, bitrev7(i as u8) as u32);
        i += 1;
    }
    out
}

const fn make_gammas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        out[i] = pow_mod_q(17, 2 * (bitrev7(i as u8) as u32) + 1);
        i += 1;
    }
    out
}

/// `ZETAS[i] = 17^(BitRev7(i)) mod 3329` (FIPS 203 Algorithms 9 & 10).
pub const ZETAS: [u16; 128] = make_zetas();

/// `GAMMAS[i] = 17^(2 * BitRev7(i) + 1) mod 3329` (FIPS 203 Algorithm 11).
pub const GAMMAS: [u16; 128] = make_gammas();

/// `128^(-1) mod 3329 = 3303` (FIPS 203 Algorithm 10).
const INV_128: u16 = 3303;

pub type Poly = [u16; N];

#[inline]
pub fn add_mod(a: u16, b: u16) -> u16 {
    ct_csub_q(a + b, Q)
}

#[inline]
pub fn sub_mod(a: u16, b: u16) -> u16 {
    ct_csub_q(a + Q - b, Q)
}

#[inline]
pub fn mul_mod(a: u16, b: u16) -> u16 {
    barrett_reduce_u32((a as u32) * (b as u32))
}

#[inline]
pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = add_mod(a[i], b[i]);
    }
    out
}

#[inline]
pub fn poly_add_assign(dst: &mut Poly, src: &Poly) {
    for i in 0..N {
        dst[i] = add_mod(dst[i], src[i]);
    }
}

#[inline]
pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = sub_mod(a[i], b[i]);
    }
    out
}

/// FIPS 203 Algorithm 9: forward NTT (in-place).
pub fn ntt(f: &mut Poly) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..(start + len) {
                let t = mul_mod(zeta, f[j + len]);
                f[j + len] = sub_mod(f[j], t);
                f[j] = add_mod(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 203 Algorithm 10: inverse NTT (in-place).
pub fn inv_ntt(f: &mut Poly) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i = i.wrapping_sub(1);
            for j in start..(start + len) {
                let t = f[j];
                f[j] = add_mod(t, f[j + len]);
                f[j + len] = mul_mod(zeta, sub_mod(f[j + len], t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in f.iter_mut() {
        *coeff = mul_mod(*coeff, INV_128);
    }
}

/// FIPS 203 Algorithm 12: multiply degree-1 polynomials modulo `X^2 - gamma`.
#[inline]
pub fn base_case_multiply(a0: u16, a1: u16, b0: u16, b1: u16, gamma: u16) -> (u16, u16) {
    let a1b1 = mul_mod(a1, b1);
    let c0 = add_mod(mul_mod(a0, b0), mul_mod(a1b1, gamma));
    let c1 = add_mod(mul_mod(a0, b1), mul_mod(a1, b0));
    (c0, c1)
}

/// FIPS 203 Algorithm 11: multiply two NTT-domain polynomials.
pub fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for (i, &gamma) in GAMMAS.iter().enumerate() {
        let (c0, c1) = base_case_multiply(f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], gamma);
        h[2 * i] = c0;
        h[2 * i + 1] = c1;
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schoolbook_negacyclic(a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u16; N];
        for i in 0..N {
            for j in 0..N {
                let p = mul_mod(a[i], b[j]);
                if i + j < N {
                    out[i + j] = add_mod(out[i + j], p);
                } else {
                    out[i + j - N] = sub_mod(out[i + j - N], p);
                }
            }
        }
        out
    }

    #[test]
    fn zetas_and_inv128_correct() {
        assert_eq!(mul_mod(128, INV_128), 1);
        assert_eq!(pow_mod_q(17, 128), Q - 1);
        assert_eq!(ZETAS[0], 1);
        assert_eq!(ZETAS[1], 1729);
        assert_eq!(GAMMAS[0], 17);
    }

    #[test]
    fn ntt_round_trip_and_convolution() {
        let mut a = [0u16; N];
        let mut b = [0u16; N];
        for i in 0..N {
            a[i] = ((i * 73 + 19) % (Q as usize)) as u16;
            b[i] = ((i * 197 + 311) % (Q as usize)) as u16;
        }
        let mut fa = a;
        ntt(&mut fa);
        let mut back = fa;
        inv_ntt(&mut back);
        assert_eq!(back, a);

        let mut fb = b;
        ntt(&mut fb);
        let mut prod = multiply_ntts(&fa, &fb);
        inv_ntt(&mut prod);
        assert_eq!(prod, schoolbook_negacyclic(&a, &b));
    }
}
