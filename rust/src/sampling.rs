//! FIPS 203 Algorithms 7–8: SampleNTT and SamplePolyCBD_eta.

use crate::ct::ct_csub_q;
use crate::keccak::{shake128, shake256_fill};
use crate::ntt::Poly;
use crate::params::{N, Q};

/// FIPS 203 Algorithm 7: `SampleNTT(rho || b1 || b2)`.
/// Note: in `K-PKE.KeyGen`, pass `(j, i)`; in `K-PKE.Encrypt`, pass `(i, j)` for `A^T`.
pub fn sample_ntt(rho: &[u8; 32], b1: u8, b2: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = b1;
    seed[33] = b2;
    let mut xof = shake128(&seed);
    let mut a = [0u16; N];
    let mut j = 0usize;
    let mut buf = [0u8; 3];
    while j < N {
        xof.squeeze(&mut buf);
        let d1 = (buf[0] as u16) | (((buf[1] & 0x0f) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
        if d1 < Q {
            a[j] = d1;
            j += 1;
        }
        if d2 < Q && j < N {
            a[j] = d2;
            j += 1;
        }
    }
    a
}

/// FIPS 203 `PRF_eta(s, b) = SHAKE256(s || b, 64 * eta)` feeding `SamplePolyCBD_eta`.
pub fn sample_poly_cbd_prf(sigma: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    debug_assert!(eta == 2 || eta == 3);
    let mut buf = [0u8; 192]; // max 64 * 3
    let len = 64 * eta;
    shake256_fill(&[sigma, &[nonce]], &mut buf[..len]);
    sample_poly_cbd(&buf[..len], eta)
}

/// FIPS 203 Algorithm 8: centered binomial distribution `CBD_eta` (branchless).
pub fn sample_poly_cbd(bytes: &[u8], eta: usize) -> Poly {
    debug_assert_eq!(bytes.len(), 64 * eta);
    let mut f = [0u16; N];
    if eta == 2 {
        for (i, coeff) in f.iter_mut().enumerate() {
            let bit_base = 4 * i;
            let byte = bytes[bit_base >> 3];
            let shift = bit_base & 7;
            let chunk = (byte >> shift) & 0x0f;
            let x = (chunk & 1) + ((chunk >> 1) & 1);
            let y = ((chunk >> 2) & 1) + ((chunk >> 3) & 1);
            *coeff = ct_csub_q((x as u16) + Q - (y as u16), Q);
        }
    } else if eta == 3 {
        for i in 0..(N / 4) {
            let b0 = bytes[3 * i] as u32;
            let b1 = bytes[3 * i + 1] as u32;
            let b2 = bytes[3 * i + 2] as u32;
            let word = b0 | (b1 << 8) | (b2 << 16);
            for k in 0..4 {
                let chunk = (word >> (6 * k)) & 0x3f;
                let x = (chunk & 1) + ((chunk >> 1) & 1) + ((chunk >> 2) & 1);
                let y = ((chunk >> 3) & 1) + ((chunk >> 4) & 1) + ((chunk >> 5) & 1);
                f[4 * i + k] = ct_csub_q((x as u16) + Q - (y as u16), Q);
            }
        }
    } else {
        panic!("unsupported eta: {eta}");
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_ntt_bounds_and_deterministic() {
        let rho = [0x42u8; 32];
        let p1 = sample_ntt(&rho, 0, 1);
        let p2 = sample_ntt(&rho, 0, 1);
        assert_eq!(p1, p2);
        assert!(p1.iter().all(|&c| c < Q));
        assert_ne!(p1, sample_ntt(&rho, 1, 0));
    }

    #[test]
    fn cbd_range_checks() {
        let sigma = [0x5au8; 32];
        for eta in [2usize, 3usize] {
            let p = sample_poly_cbd_prf(&sigma, 7, eta);
            for &c in &p {
                let ok = c <= (eta as u16) || c >= Q - (eta as u16);
                assert!(ok, "eta={eta} out-of-range coeff={c}");
            }
        }
    }
}
