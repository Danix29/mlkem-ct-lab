//! FIPS 203 Algorithms 13–18: K-PKE and ML-KEM (internal deterministic APIs).
//!
//! Final FIPS 203 domain separation is enforced (`G(d || [k])` in KeyGen_internal),
//! along with §7.2 encapsulation-key checks and §7.3 constant-time implicit rejection.

use crate::ct::{ct_cmov, ct_eq_mask, ct_zeroize};
use crate::encode::{
    byte_decode, byte_encode, decode_message, encode_message, poly_compress, poly_decompress,
};
use crate::keccak::{sha3_256, sha3_512, shake256_fill};
use crate::ntt::{inv_ntt, multiply_ntts, ntt, poly_add, poly_add_assign, poly_sub, Poly};
use crate::params::{Params, MAX_K, N};
use crate::sampling::{sample_ntt, sample_poly_cbd_prf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemError {
    InvalidLength,
    InvalidEncapsulationKey,
    InvalidDecapsulationKeyHash,
}

fn kpke_keygen(p: Params, d: &[u8; 32], ek_out: &mut [u8], dk_pke_out: &mut [u8]) {
    // Final FIPS 203 Algorithm 13: (rho, sigma) <- G(d || k).
    let k_byte = [p.k as u8];
    let g = sha3_512(&[d, &k_byte]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..]);

    let mut s_hat = [[0u16; N]; MAX_K];
    let mut e_hat = [[0u16; N]; MAX_K];
    for (i, poly) in s_hat.iter_mut().enumerate().take(p.k) {
        *poly = sample_poly_cbd_prf(&sigma, i as u8, p.eta1);
        ntt(poly);
    }
    for (i, poly) in e_hat.iter_mut().enumerate().take(p.k) {
        *poly = sample_poly_cbd_prf(&sigma, (p.k + i) as u8, p.eta1);
        ntt(poly);
    }

    for (i, e_i) in e_hat.iter().enumerate().take(p.k) {
        let mut t_i = *e_i;
        for (j, s_j) in s_hat.iter().enumerate().take(p.k) {
            // Matrix element A_hat[i][j] = SampleNTT(rho || j || i).
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            let prod = multiply_ntts(&a_ij, s_j);
            poly_add_assign(&mut t_i, &prod);
        }
        byte_encode(&t_i, 12, &mut ek_out[384 * i..384 * (i + 1)]);
        byte_encode(&s_hat[i], 12, &mut dk_pke_out[384 * i..384 * (i + 1)]);
    }
    ek_out[384 * p.k..384 * p.k + 32].copy_from_slice(&rho);
    ct_zeroize(&mut sigma);
}

fn kpke_encrypt(p: Params, ek: &[u8], m: &[u8; 32], r: &[u8; 32], ct_out: &mut [u8]) {
    let mut t_hat = [[0u16; N]; MAX_K];
    for (i, poly) in t_hat.iter_mut().enumerate().take(p.k) {
        let _ = byte_decode(&ek[384 * i..384 * (i + 1)], 12, poly, false);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * p.k..384 * p.k + 32]);

    let mut y_hat = [[0u16; N]; MAX_K];
    for (i, poly) in y_hat.iter_mut().enumerate().take(p.k) {
        *poly = sample_poly_cbd_prf(r, i as u8, p.eta1);
        ntt(poly);
    }

    let c1_stride = (p.du as usize) * 32;
    for i in 0..p.k {
        let mut u_i = [0u16; N];
        for (j, y_j) in y_hat.iter().enumerate().take(p.k) {
            // Transpose: A_hat^T[i][j] = A_hat[j][i] = SampleNTT(rho || i || j).
            let a_ji = sample_ntt(&rho, i as u8, j as u8);
            let prod = multiply_ntts(&a_ji, y_j);
            poly_add_assign(&mut u_i, &prod);
        }
        inv_ntt(&mut u_i);
        let e1_i = sample_poly_cbd_prf(r, (p.k + i) as u8, p.eta2);
        u_i = poly_add(&u_i, &e1_i);
        poly_compress(&mut u_i, p.du);
        byte_encode(&u_i, p.du, &mut ct_out[c1_stride * i..c1_stride * (i + 1)]);
    }

    let mut v = [0u16; N];
    for j in 0..p.k {
        let prod = multiply_ntts(&t_hat[j], &y_hat[j]);
        poly_add_assign(&mut v, &prod);
    }
    inv_ntt(&mut v);
    let e2 = sample_poly_cbd_prf(r, (2 * p.k) as u8, p.eta2);
    let mu = decode_message(m);
    v = poly_add(&v, &e2);
    v = poly_add(&v, &mu);
    poly_compress(&mut v, p.dv);
    let c1_len = p.c1_bytes();
    byte_encode(&v, p.dv, &mut ct_out[c1_len..c1_len + p.c2_bytes()]);
}

fn kpke_decrypt(p: Params, dk_pke: &[u8], ct: &[u8]) -> [u8; 32] {
    let c1_stride = (p.du as usize) * 32;
    let c1_len = p.c1_bytes();
    let mut inner = [0u16; N];
    let mut u_i = [0u16; N];
    let mut s_i = [0u16; N];
    for i in 0..p.k {
        let _ = byte_decode(
            &ct[c1_stride * i..c1_stride * (i + 1)],
            p.du,
            &mut u_i,
            false,
        );
        poly_decompress(&mut u_i, p.du);
        ntt(&mut u_i);
        let _ = byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12, &mut s_i, false);
        let prod = multiply_ntts(&s_i, &u_i);
        poly_add_assign(&mut inner, &prod);
    }
    inv_ntt(&mut inner);

    let mut v: Poly = [0u16; N];
    let _ = byte_decode(&ct[c1_len..c1_len + p.c2_bytes()], p.dv, &mut v, false);
    poly_decompress(&mut v, p.dv);
    let w = poly_sub(&v, &inner);
    encode_message(&w)
}

/// FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)`.
pub fn keygen_internal(
    p: Params,
    d: &[u8; 32],
    z: &[u8; 32],
    ek_out: &mut [u8],
    dk_out: &mut [u8],
) -> Result<(), KemError> {
    if ek_out.len() != p.ek_bytes || dk_out.len() != p.dk_bytes {
        return Err(KemError::InvalidLength);
    }
    let dk_pke_len = p.dk_pke_bytes();
    kpke_keygen(p, d, ek_out, &mut dk_out[..dk_pke_len]);
    let ek_off = dk_pke_len;
    let h_off = ek_off + p.ek_bytes;
    let z_off = h_off + 32;
    dk_out[ek_off..h_off].copy_from_slice(ek_out);
    let h = sha3_256(&[ek_out]);
    dk_out[h_off..z_off].copy_from_slice(&h);
    dk_out[z_off..z_off + 32].copy_from_slice(z);
    Ok(())
}

/// Validate encapsulation key length and canonical coefficients (`< 3329`, FIPS 203 §7.2).
pub fn validate_ek(p: Params, ek: &[u8]) -> Result<(), KemError> {
    if ek.len() != p.ek_bytes {
        return Err(KemError::InvalidLength);
    }
    let mut tmp = [0u16; N];
    for i in 0..p.k {
        if !byte_decode(&ek[384 * i..384 * (i + 1)], 12, &mut tmp, true) {
            return Err(KemError::InvalidEncapsulationKey);
        }
    }
    Ok(())
}

/// Validate decapsulation key length and embedded `H(ek)` hash check (FIPS 203 §7.3).
pub fn validate_dk(p: Params, dk: &[u8]) -> Result<(), KemError> {
    if dk.len() != p.dk_bytes {
        return Err(KemError::InvalidLength);
    }
    let ek_off = p.dk_pke_bytes();
    let h_off = ek_off + p.ek_bytes;
    let ek = &dk[ek_off..h_off];
    let h = &dk[h_off..h_off + 32];
    if sha3_256(&[ek]) != h {
        return Err(KemError::InvalidDecapsulationKeyHash);
    }
    Ok(())
}

/// FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)`.
pub fn encaps_internal(
    p: Params,
    ek: &[u8],
    m: &[u8; 32],
    ct_out: &mut [u8],
    ss_out: &mut [u8; 32],
) -> Result<(), KemError> {
    validate_ek(p, ek)?;
    if ct_out.len() != p.ct_bytes {
        return Err(KemError::InvalidLength);
    }
    let h = sha3_256(&[ek]);
    let mut g = sha3_512(&[m, &h]);
    ss_out.copy_from_slice(&g[..32]);
    let mut r = [0u8; 32];
    r.copy_from_slice(&g[32..]);
    kpke_encrypt(p, ek, m, &r, ct_out);
    ct_zeroize(&mut r);
    ct_zeroize(&mut g);
    Ok(())
}

/// FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, c)` with constant-time implicit rejection.
pub fn decaps_internal(
    p: Params,
    dk: &[u8],
    ct: &[u8],
    ss_out: &mut [u8; 32],
) -> Result<(), KemError> {
    validate_dk(p, dk)?;
    if ct.len() != p.ct_bytes {
        return Err(KemError::InvalidLength);
    }
    let dk_pke_len = p.dk_pke_bytes();
    let ek_off = dk_pke_len;
    let h_off = ek_off + p.ek_bytes;
    let z_off = h_off + 32;

    let dk_pke = &dk[..dk_pke_len];
    let ek = &dk[ek_off..h_off];
    let h = &dk[h_off..z_off];
    let z = &dk[z_off..z_off + 32];

    let mut m_prime = kpke_decrypt(p, dk_pke, ct);
    let mut g = sha3_512(&[&m_prime, h]);
    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&g[..32]);
    r_prime.copy_from_slice(&g[32..]);

    let mut k_bar = [0u8; 32];
    shake256_fill(&[z, ct], &mut k_bar);

    let mut ct_prime = [0u8; 1568]; // max ciphertext size (ML-KEM-1024)
    kpke_encrypt(p, ek, &m_prime, &r_prime, &mut ct_prime[..p.ct_bytes]);

    // Constant-time equality and selection: zero branches on c == c'.
    let mask = ct_eq_mask(ct, &ct_prime[..p.ct_bytes]);
    ss_out.copy_from_slice(&k_bar);
    ct_cmov(ss_out, &k_prime, mask);

    ct_zeroize(&mut m_prime);
    ct_zeroize(&mut g);
    ct_zeroize(&mut k_prime);
    ct_zeroize(&mut r_prime);
    ct_zeroize(&mut k_bar);
    ct_zeroize(&mut ct_prime[..p.ct_bytes]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{ML_KEM_1024, ML_KEM_512, ML_KEM_768};

    #[test]
    fn round_trip_and_implicit_rejection_all_params() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
            let mut ek = vec![0u8; p.ek_bytes];
            let mut dk = vec![0u8; p.dk_bytes];
            let mut ct = vec![0u8; p.ct_bytes];
            let mut ss_e = [0u8; 32];
            let mut ss_d = [0u8; 32];
            keygen_internal(p, &d, &z, &mut ek, &mut dk).unwrap();
            encaps_internal(p, &ek, &m, &mut ct, &mut ss_e).unwrap();
            decaps_internal(p, &dk, &ct, &mut ss_d).unwrap();
            assert_eq!(ss_e, ss_d, "round-trip failed for {}", p.name);

            // Corrupt 1 bit -> implicit rejection must match J(z || ct_bad).
            let mut ct_bad = ct.clone();
            ct_bad[0] ^= 0x01;
            let mut ss_bad = [0u8; 32];
            decaps_internal(p, &dk, &ct_bad, &mut ss_bad).unwrap();
            assert_ne!(ss_bad, ss_e, "corrupted ct matched valid ss for {}", p.name);
            let mut expected_rej = [0u8; 32];
            shake256_fill(&[&z, &ct_bad], &mut expected_rej);
            assert_eq!(
                ss_bad, expected_rej,
                "implicit rejection mismatch for {}",
                p.name
            );

            // Corrupt H(ek) inside dk -> explicit rejection per §7.3.
            let mut dk_bad = dk.clone();
            dk_bad[p.dk_bytes - 33] ^= 0xff;
            assert_eq!(
                decaps_internal(p, &dk_bad, &ct, &mut ss_d),
                Err(KemError::InvalidDecapsulationKeyHash)
            );
        }
    }

    #[test]
    fn malformed_ek_rejected() {
        let p = ML_KEM_768;
        let d = [0x01u8; 32];
        let z = [0x02u8; 32];
        let m = [0x03u8; 32];
        let mut ek = vec![0u8; p.ek_bytes];
        let mut dk = vec![0u8; p.dk_bytes];
        keygen_internal(p, &d, &z, &mut ek, &mut dk).unwrap();
        // Force first 12-bit coefficient to 0xfff (4095 >= 3329).
        ek[0] = 0xff;
        ek[1] |= 0x0f;
        let mut ct = vec![0u8; p.ct_bytes];
        let mut ss = [0u8; 32];
        assert_eq!(
            encaps_internal(p, &ek, &m, &mut ct, &mut ss),
            Err(KemError::InvalidEncapsulationKey)
        );
    }
}
