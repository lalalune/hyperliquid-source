//! RE-010 probe (MIT): serde_json PrettyFormatter collect_seq over a Vec of 0x200-byte elements.
use serde::ser::{Serialize, Serializer};
pub struct X(pub [u8; 0x200]);
impl Serialize for X {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = std::hint::black_box(self);
        if v.0[0] == 255 { return Err(serde::ser::Error::custom("e")); }
        s.serialize_u8(v.0[1])
    }
}
pub type Ser = serde_json::Serializer<&'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
#[unsafe(no_mangle)]
pub static ZZ_SEQ: fn(&'static mut Ser, &'static Vec<X>) -> Result<(), serde_json::Error> = <&'static mut Ser as Serializer>::collect_seq::<&'static Vec<X>>;
