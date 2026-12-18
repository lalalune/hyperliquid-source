//! Fee schedule field probe. Fees is a test container, not a recovered parent.
#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
#[inline(never)]
fn raw<S: Serializer>(buf: &mut [u8], src: &[u8], s: S) -> Result<S::Ok, S::Error> {
    buf[..2].copy_from_slice(b"0x");
    for (dst, byte) in buf[2..].chunks_exact_mut(2).zip(src) {
        let digits = b"0123456789abcdef";
        dst[0] = digits[(byte >> 4) as usize];
        dst[1] = digits[(byte & 15) as usize];
    }
    s.serialize_str(std::str::from_utf8(buf).map_err(serde::ser::Error::custom)?)
}
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        raw(&mut [0u8; 42], &self.0, s)
    }
}
#[inline(never)]
fn destination<S: SerializeStruct>(writer: &mut S, value: &Address) -> Result<(), S::Error> {
    writer.serialize_field("destination", value)
}
struct Fees(Address, u64);
impl Serialize for Fees {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut writer = s.serialize_struct("Fees", 2)?;
        destination(&mut writer, &self.0)?;
        writer.serialize_field("amount", &self.1)?;
        writer.end()
    }
}
fn main() {
    std::hint::black_box(raw::<&mut Writer> as *const ());
    std::hint::black_box(Vec::<u64>::reserve as *const ());
    let user = Fees(Address(std::hint::black_box([3; 20])), 1);
    std::hint::black_box(serde_json::to_vec_pretty(&user).unwrap());
    let mut v = Vec::new();
    let mut s = serde_json::Serializer::pretty(&mut v);
    raw(&mut [0u8; 66], &std::hint::black_box([0u8; 32]), &mut s).unwrap();
    std::hint::black_box(v);
}
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

#[test]
fn leading_zero_and_high_bit() {
    for b in [0, 1, 15, 16, 128, 255] {
        let bytes = serde_json::to_vec_pretty(&Fees(Address([b; 20]), 0)).unwrap();
        let field = format!(
            "  \"destination\": \"0x{}\",",
            format!("{b:02x}").repeat(20)
        );
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap().lines().nth(1),
            Some(field.as_str())
        );
    }
}
