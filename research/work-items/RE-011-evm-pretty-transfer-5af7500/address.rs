pub struct H160(pub [u8; 20]);

impl Serialize for H160 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = const_hex::Buffer::<20, true>::new();
        s.serialize_str(buf.format(&self.0))
    }
}

#[test]
fn address_width() {
    let value = serde_json::to_string_pretty(&H160([0x0e; 20])).unwrap();
    assert_eq!(value, format!("\"0x{}\"", "0e".repeat(20)));
}
