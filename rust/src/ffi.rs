//! C ABI exports for auditing compiled `libmlkem_ct.a` with Valgrind/TIMECOP and `dudect`.

use crate::kem::{decaps_internal, encaps_internal, keygen_internal};
use crate::params::ML_KEM_768;
use core::slice;

/// Generate an ML-KEM-768 keypair from 32-byte seeds `d` and `z`.
///
/// # Safety
/// Caller must provide valid non-null pointers for `d` (32 B), `z` (32 B),
/// `ek_out` (1184 B), and `dk_out` (2400 B).
#[no_mangle]
pub unsafe extern "C" fn mlkem768_keygen_internal(
    d: *const u8,
    z: *const u8,
    ek_out: *mut u8,
    dk_out: *mut u8,
) -> i32 {
    if d.is_null() || z.is_null() || ek_out.is_null() || dk_out.is_null() {
        return -1;
    }
    let d_arr: &[u8; 32] = unsafe { &*(d as *const [u8; 32]) };
    let z_arr: &[u8; 32] = unsafe { &*(z as *const [u8; 32]) };
    let ek = unsafe { slice::from_raw_parts_mut(ek_out, ML_KEM_768.ek_bytes) };
    let dk = unsafe { slice::from_raw_parts_mut(dk_out, ML_KEM_768.dk_bytes) };
    match keygen_internal(ML_KEM_768, d_arr, z_arr, ek, dk) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Encapsulate an ML-KEM-768 shared secret from `ek` and 32-byte randomness `m`.
///
/// # Safety
/// Caller must provide valid non-null pointers for `ek` (1184 B), `m` (32 B),
/// `ct_out` (1088 B), and `ss_out` (32 B).
#[no_mangle]
pub unsafe extern "C" fn mlkem768_encaps_internal(
    ek: *const u8,
    m: *const u8,
    ct_out: *mut u8,
    ss_out: *mut u8,
) -> i32 {
    if ek.is_null() || m.is_null() || ct_out.is_null() || ss_out.is_null() {
        return -1;
    }
    let ek_s = unsafe { slice::from_raw_parts(ek, ML_KEM_768.ek_bytes) };
    let m_arr: &[u8; 32] = unsafe { &*(m as *const [u8; 32]) };
    let ct = unsafe { slice::from_raw_parts_mut(ct_out, ML_KEM_768.ct_bytes) };
    let ss: &mut [u8; 32] = unsafe { &mut *(ss_out as *mut [u8; 32]) };
    match encaps_internal(ML_KEM_768, ek_s, m_arr, ct, ss) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Decapsulate an ML-KEM-768 ciphertext using `dk` with constant-time implicit rejection.
///
/// # Safety
/// Caller must provide valid non-null pointers for `dk` (2400 B), `ct` (1088 B),
/// and `ss_out` (32 B).
#[no_mangle]
pub unsafe extern "C" fn mlkem768_decaps(dk: *const u8, ct: *const u8, ss_out: *mut u8) -> i32 {
    if dk.is_null() || ct.is_null() || ss_out.is_null() {
        return -1;
    }
    let dk_s = unsafe { slice::from_raw_parts(dk, ML_KEM_768.dk_bytes) };
    let ct_s = unsafe { slice::from_raw_parts(ct, ML_KEM_768.ct_bytes) };
    let ss: &mut [u8; 32] = unsafe { &mut *(ss_out as *mut [u8; 32]) };
    match decaps_internal(ML_KEM_768, dk_s, ct_s, ss) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}
