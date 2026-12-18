
#[repr(transparent)]
pub struct BlockHash([u8; 32]);

impl Serialize for BlockHash {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return s.serialize_bytes(&self.0);
        }
        let digits = b"0123456789abcdef";
        let mut out = [0u8; 66];
        out[..2].copy_from_slice(b"0x");
        for (pair, byte) in out[2..].chunks_exact_mut(2).zip(self.0) {
            pair[0] = digits[usize::from(byte >> 4)];
            pair[1] = digits[usize::from(byte & 15)];
        }
        s.serialize_str(std::str::from_utf8(&out).expect("ASCII hex"))
    }
}
