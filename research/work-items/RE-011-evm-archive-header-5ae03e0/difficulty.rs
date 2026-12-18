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
