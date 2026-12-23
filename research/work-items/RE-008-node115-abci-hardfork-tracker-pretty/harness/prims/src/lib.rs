pub struct H160(pub [u8; 20]);
impl serde::Serialize for H160 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut b = [0u8; 42];
        b[0] = b'0'; b[1] = b'x';
        const T: &[u8; 16] = b"0123456789abcdef";
        for (i, x) in self.0.iter().enumerate() { b[2 + 2 * i] = T[(x >> 4) as usize]; b[3 + 2 * i] = T[(x & 15) as usize]; }
        s.serialize_str(core::str::from_utf8(&b).unwrap())
    }
}

pub struct U256(pub [u64; 4]);
impl serde::Serialize for U256 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{:x}{:x}{:x}{:x}", self.0[3], self.0[2], self.0[1], self.0[0]))
    }
}

/// Stand-in for primitive_types::H256 (32-byte hash, impl-serde 0x-prefixed hex).
pub struct H256(pub [u8; 32]);
impl serde::Serialize for H256 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut b = [0u8; 66];
        b[0] = b'0'; b[1] = b'x';
        const T: &[u8; 16] = b"0123456789abcdef";
        for (i, x) in self.0.iter().enumerate() { b[2 + 2 * i] = T[(x >> 4) as usize]; b[3 + 2 * i] = T[(x & 15) as usize]; }
        s.serialize_str(core::str::from_utf8(&b).unwrap())
    }
}
