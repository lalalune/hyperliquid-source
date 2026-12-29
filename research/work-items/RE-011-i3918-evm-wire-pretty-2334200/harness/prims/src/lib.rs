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

// The harness stores least-significant limbs first. Use minimal quantity notation.
pub struct U256(pub [u64; 4]);
impl serde::Serialize for U256 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let top = self.0.iter().rposition(|&x| x != 0).unwrap_or(0);
        let mut hex = format!("0x{:x}", self.0[top]);
        for limb in self.0[..top].iter().rev() {
            write!(hex, "{limb:016x}").unwrap();
        }
        s.serialize_str(&hex)
    }
}
