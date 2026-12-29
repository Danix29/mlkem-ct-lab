//! FIPS 203 Compress_d, Decompress_d, ByteEncode_d, and ByteDecode_d.
//!
//! Zero division (`/`) or remainder (`%`) instructions are emitted in `compress_d`:
//! division by `q = 3329` uses the exact Barrett multiplier `ceil(2^36 / 3329) = 20_642_679`.

use crate::ntt::Poly;
use crate::params::{N, Q};

/// Exact Barrett multiplier `ceil(2^36 / 3329)` proven exact on all `x in 0..3329`
/// and `d in {1, 4, 5, 10, 11}`.
const COMPRESS_M: u64 = 20_642_679;
const COMPRESS_SHIFT: u32 = 36;

/// Constant-time FIPS 203 `Compress_d(x) = round((2^d / q) * x) mod 2^d`.
#[inline(never)]
#[no_mangle]
pub extern "C" fn mlkem_compress_d(x: u16, d: u32) -> u16 {
    let num = ((x as u64) << d) + ((Q as u64) / 2);
    let q_hat = (num.wrapping_mul(COMPRESS_M)) >> COMPRESS_SHIFT;
    let mask = (1u64 << d) - 1;
    (q_hat & mask) as u16
}

/// FIPS 203 `Decompress_d(y) = round((q / 2^d) * y)`.
#[inline]
pub fn decompress_d(y: u16, d: u32) -> u16 {
    let num = (y as u32) * (Q as u32) + (1u32 << (d - 1));
    (num >> d) as u16
}

/// Compress all 256 coefficients of `p` in place.
pub fn poly_compress(p: &mut Poly, d: u32) {
    for c in p.iter_mut() {
        *c = mlkem_compress_d(*c, d);
    }
}

/// Decompress all 256 coefficients of `p` in place.
pub fn poly_decompress(p: &mut Poly, d: u32) {
    for c in p.iter_mut() {
        *c = decompress_d(*c, d);
    }
}

/// FIPS 203 Algorithm 5: `ByteEncode_d` (little-endian bit packing).
pub fn byte_encode(f: &Poly, d: u32, out: &mut [u8]) {
    let expected = (32 * d) as usize;
    debug_assert_eq!(out.len(), expected);
    for b in out.iter_mut() {
        *b = 0;
    }
    let mask = (1u32 << d) - 1;
    let mut bit_pos = 0usize;
    for &coeff in f.iter() {
        let mut val = (coeff as u32) & mask;
        for _ in 0..d {
            out[bit_pos >> 3] |= ((val & 1) as u8) << (bit_pos & 7);
            val >>= 1;
            bit_pos += 1;
        }
    }
}

/// FIPS 203 Algorithm 6: `ByteDecode_d`.
/// When `check_mod_q` is true (for `d == 12` encapsulation key validation per §7.2),
/// returns `false` if any coefficient is `>= 3329`.
pub fn byte_decode(bytes: &[u8], d: u32, out: &mut Poly, check_mod_q: bool) -> bool {
    let expected = (32 * d) as usize;
    debug_assert_eq!(bytes.len(), expected);
    let mut bit_pos = 0usize;
    let mut ok = true;
    for coeff in out.iter_mut() {
        let mut val = 0u16;
        for k in 0..d {
            let bit = ((bytes[bit_pos >> 3] >> (bit_pos & 7)) & 1) as u16;
            val |= bit << k;
            bit_pos += 1;
        }
        if check_mod_q && val >= Q {
            ok = false;
        }
        *coeff = val;
    }
    ok
}

/// Convenience helper for encoding `m` (`32 B`) via `ByteDecode_1` + `Decompress_1`.
pub fn decode_message(m: &[u8; 32]) -> Poly {
    let mut poly = [0u16; N];
    let _ = byte_decode(m, 1, &mut poly, false);
    poly_decompress(&mut poly, 1);
    poly
}

/// Convenience helper for `Compress_1` + `ByteEncode_1` -> `32 B`.
pub fn encode_message(p: &Poly) -> [u8; 32] {
    let mut tmp = *p;
    poly_compress(&mut tmp, 1);
    let mut out = [0u8; 32];
    byte_encode(&tmp, 1, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_d_exhaustive_exact() {
        for d in [1u32, 4, 5, 10, 11] {
            let mask = (1u32 << d) - 1;
            for x in 0..Q {
                let exact = ((((x as u32) << d) + 1664) / (Q as u32)) & mask;
                let ct = mlkem_compress_d(x, d) as u32;
                assert_eq!(ct, exact, "mismatch d={d} x={x}: ct={ct} exact={exact}");
            }
        }
    }

    #[test]
    fn byte_codec_round_trips() {
        for d in [1u32, 4, 5, 10, 11, 12] {
            let modulus = if d == 12 { Q } else { 1u16 << d };
            let mut src = [0u16; N];
            for (i, c) in src.iter_mut().enumerate() {
                *c = ((i as u32 * 97 + 13) % (modulus as u32)) as u16;
            }
            let mut buf = vec![0u8; (32 * d) as usize];
            byte_encode(&src, d, &mut buf);
            let mut dst = [0u16; N];
            assert!(byte_decode(&buf, d, &mut dst, d == 12));
            assert_eq!(dst, src);
        }
    }

    #[test]
    fn byte_decode_12_rejects_noncanonical() {
        let mut src = [0u16; N];
        src[17] = Q;
        let mut buf = [0u8; 384];
        byte_encode(&src, 12, &mut buf);
        let mut dst = [0u16; N];
        assert!(!byte_decode(&buf, 12, &mut dst, true));
    }
}
