//! Exact parameter sets from NIST FIPS 203 (Tables 2 and 3).

pub const N: usize = 256;
pub const Q: u16 = 3329;
pub const MAX_K: usize = 4;

/// Static dimensions and noise/compression parameters for an ML-KEM parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub name: &'static str,
    pub k: usize,
    pub eta1: usize,
    pub eta2: usize,
    pub du: u32,
    pub dv: u32,
    pub ek_bytes: usize,
    pub dk_bytes: usize,
    pub ct_bytes: usize,
    pub ss_bytes: usize,
}

impl Params {
    #[inline]
    pub const fn dk_pke_bytes(&self) -> usize {
        384 * self.k
    }

    #[inline]
    pub const fn c1_bytes(&self) -> usize {
        (self.du as usize) * self.k * 32
    }

    #[inline]
    pub const fn c2_bytes(&self) -> usize {
        (self.dv as usize) * 32
    }
}

pub const ML_KEM_512: Params = Params {
    name: "ML-KEM-512",
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_bytes: 800,
    dk_bytes: 1632,
    ct_bytes: 768,
    ss_bytes: 32,
};

pub const ML_KEM_768: Params = Params {
    name: "ML-KEM-768",
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_bytes: 1184,
    dk_bytes: 2400,
    ct_bytes: 1088,
    ss_bytes: 32,
};

pub const ML_KEM_1024: Params = Params {
    name: "ML-KEM-1024",
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
    ek_bytes: 1568,
    dk_bytes: 3168,
    ct_bytes: 1568,
    ss_bytes: 32,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips203_table_sizes() {
        for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
            assert_eq!(p.ek_bytes, 384 * p.k + 32);
            assert_eq!(p.dk_bytes, 768 * p.k + 96);
            assert_eq!(p.ct_bytes, p.c1_bytes() + p.c2_bytes());
            assert_eq!(p.ss_bytes, 32);
        }
    }
}
