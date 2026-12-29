//! Zero-dependency constant-time implementation of NIST FIPS 203 (ML-KEM).
//!
//! Designed for side-channel auditing (assembly `objdump`, Valgrind/`TIMECOP`,
//! and `dudect`) and bit-for-bit interoperability testing against OpenSSL 3.5+.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod ct;
pub mod encode;
pub mod ffi;
pub mod keccak;
pub mod kem;
pub mod ntt;
pub mod params;
pub mod sampling;

pub use kem::{
    decaps_internal, encaps_internal, keygen_internal, validate_dk, validate_ek, KemError,
};
pub use params::{Params, ML_KEM_1024, ML_KEM_512, ML_KEM_768};
