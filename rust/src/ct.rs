//! Constant-time primitives guarded with `black_box` to deter branch lowering.

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};

/// Return `0xff` if `a == b` and `0x00` otherwise, without secret-dependent branches.
///
/// # Safety
/// Callers guarantee `a` and `b` are valid for reads of `len` bytes.
#[inline(never)]
#[no_mangle]
pub unsafe extern "C" fn mlkem_ct_eq_mask(a: *const u8, b: *const u8, len: usize) -> u8 {
    let mut diff: u8 = 0;
    for i in 0..len {
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        diff |= black_box(x ^ y);
    }
    // `diff == 0` -> 0x00; `diff != 0` -> high bit set in `(diff | -diff)`.
    let d = black_box(diff) as u32;
    let nonzero = ((d | d.wrapping_neg()) >> 31) as u8;
    let is_zero = black_box(nonzero ^ 1);
    is_zero.wrapping_neg()
}

/// Safe slice wrapper around [`mlkem_ct_eq_mask`].
#[inline]
pub fn ct_eq_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    // SAFETY: slice pointers are valid for `a.len()` bytes when lengths match.
    unsafe { mlkem_ct_eq_mask(a.as_ptr(), b.as_ptr(), a.len()) }
}

/// Copy `src` into `dst` when `mask == 0xff`, leave `dst` unchanged when `mask == 0x00`.
#[inline(never)]
pub fn ct_cmov(dst: &mut [u8], src: &[u8], mask: u8) {
    debug_assert_eq!(dst.len(), src.len());
    let m = black_box(mask);
    let inv = black_box(!m);
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = (black_box(*d) & inv) | (black_box(s) & m);
    }
}

/// Constant-time modular subtraction returning `a` if `a < q` else `a - q`, for `a < 2*q`.
#[inline]
pub fn ct_csub_q(a: u16, q: u16) -> u16 {
    let diff = (a as i32) - (q as i32);
    // Arithmetic right shift produces 0xffffffff when diff < 0, else 0.
    let mask = black_box((diff >> 31) as u16);
    (diff as u16).wrapping_add(mask & q)
}

/// Constant-time Barrett reduction `x mod 3329` for `x <= 3329 * 3329 + 3329`.
/// Uses `m = floor(2^36 / 3329) = 20_642_678` (zero division instructions).
#[inline]
pub fn barrett_reduce_u32(x: u32) -> u16 {
    const Q: u32 = 3329;
    const M: u64 = 20_642_678;
    const SHIFT: u32 = 36;
    let q_hat = ((x as u64).wrapping_mul(M) >> SHIFT) as u32;
    let r = x.wrapping_sub(q_hat.wrapping_mul(Q)) as u16;
    ct_csub_q(r, 3329)
}

/// Volatile zeroization of sensitive buffers.
#[inline(never)]
pub fn ct_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_and_cmov_work() {
        let a = [1u8, 2, 3, 4];
        let b = [1u8, 2, 3, 4];
        let c = [1u8, 2, 9, 4];
        assert_eq!(ct_eq_mask(&a, &b), 0xff);
        assert_eq!(ct_eq_mask(&a, &c), 0x00);

        let mut dst = [0xaa; 4];
        let src = [0x55; 4];
        ct_cmov(&mut dst, &src, 0x00);
        assert_eq!(dst, [0xaa; 4]);
        ct_cmov(&mut dst, &src, 0xff);
        assert_eq!(dst, [0x55; 4]);
    }

    #[test]
    fn barrett_matches_exact_mod() {
        for x in [
            0u32,
            1,
            3328,
            3329,
            3330,
            6657,
            6658,
            999_999,
            3329 * 3329,
            3329 * 3329 + 3329,
        ] {
            assert_eq!(barrett_reduce_u32(x), (x % 3329) as u16, "x={x}");
        }
    }
}
