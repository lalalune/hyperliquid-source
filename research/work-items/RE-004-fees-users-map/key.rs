// Key keeps a newtype boundary for the tuple's bytes-only probe.
// The row's optional Address uses the derived newtype serializer.
struct Key([u8; 20]);

impl Serialize for Key {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(hex_text::to_hex_raw(&mut text, &self.0, false))
    }
}
