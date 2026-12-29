//! Minimal pure-Rust FIPS 202 Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256).
//!
//! All state operations use fixed bitwise/rotation logic with zero lookup tables
//! or secret-dependent branches.

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

#[inline]
pub fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let t = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                st[x + 5 * y] ^= t;
            }
        }
        // Rho + Pi
        let mut last = st[1];
        for i in 0..24 {
            let j = PI_LANES[i];
            let tmp = st[j];
            st[j] = last.rotate_left(RHO_OFFSETS[i]);
            last = tmp;
        }
        // Chi
        for y in 0..5 {
            let row = y * 5;
            let t = [st[row], st[row + 1], st[row + 2], st[row + 3], st[row + 4]];
            for x in 0..5 {
                st[row + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        // Iota
        st[0] ^= rc;
    }
}

#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    delim: u8,
    finalized: bool,
}

impl Sponge {
    pub fn new(rate: usize, delim: u8) -> Self {
        Self {
            state: [0u64; 25],
            rate,
            pos: 0,
            delim,
            finalized: false,
        }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        debug_assert!(!self.finalized);
        for &b in data {
            let word = self.pos / 8;
            let shift = (self.pos % 8) * 8;
            self.state[word] ^= (b as u64) << shift;
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    pub fn finalize(&mut self) {
        if self.finalized {
            return;
        }
        let w1 = self.pos / 8;
        let s1 = (self.pos % 8) * 8;
        self.state[w1] ^= (self.delim as u64) << s1;
        let last = self.rate - 1;
        let w2 = last / 8;
        let s2 = (last % 8) * 8;
        self.state[w2] ^= 0x80u64 << s2;
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.finalized = true;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.finalize();
        for byte in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let word = self.pos / 8;
            let shift = (self.pos % 8) * 8;
            *byte = (self.state[word] >> shift) as u8;
            self.pos += 1;
        }
    }
}

/// FIPS 203 `H(s) = SHA3-256(s)`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut sp = Sponge::new(136, 0x06);
    for p in parts {
        sp.absorb(p);
    }
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

/// FIPS 203 `G(c) = SHA3-512(c)`.
pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut sp = Sponge::new(72, 0x06);
    for p in parts {
        sp.absorb(p);
    }
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

/// FIPS 203 `XOF = SHAKE128`.
pub fn shake128(seed: &[u8]) -> Sponge {
    let mut sp = Sponge::new(168, 0x1f);
    sp.absorb(seed);
    sp.finalize();
    sp
}

/// FIPS 203 `PRF_eta` / `J` = `SHAKE256`.
pub fn shake256_fill(parts: &[&[u8]], out: &mut [u8]) {
    let mut sp = Sponge::new(136, 0x1f);
    for p in parts {
        sp.absorb(p);
    }
    sp.squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn nist_cavp_empty_digests() {
        assert_eq!(
            to_hex(&sha3_256(&[b""])),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            to_hex(&sha3_512(&[b""])),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        let mut s128 = [0u8; 32];
        shake128(b"").squeeze(&mut s128);
        assert_eq!(
            to_hex(&s128),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        let mut s256 = [0u8; 32];
        shake256_fill(&[b""], &mut s256);
        assert_eq!(
            to_hex(&s256),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }
}
