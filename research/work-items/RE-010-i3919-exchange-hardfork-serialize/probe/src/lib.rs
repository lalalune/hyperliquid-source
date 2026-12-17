//! RE-010 probe (MIT): serde Serialize of the exchange Hardfork struct {version, round} into serde_json
//! PrettyFormatter, as in node #115 0x4200260.
use serde::ser::{Serialize, SerializeStruct, Serializer};
pub struct Round(pub u64);
impl Serialize for Round {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { round_u64(s, &self.0) }
}
#[inline(never)]
fn round_u64<S: Serializer>(s: S, v: &u64) -> Result<S::Ok, S::Error> { s.serialize_u64(*v) }
#[repr(C)]
pub struct Hardfork {
    pub version: u64,
    pub round: Round,
}
impl Serialize for Hardfork {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Hardfork", 2)?;
        st.serialize_field("version", &self.version)?;
        st.serialize_field("round", &self.round)?;
        st.end()
    }
}
#[unsafe(no_mangle)]
pub fn zz_main(p: &Hardfork, ser: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>) -> Result<(), serde_json::Error> {
    p.serialize(ser)
}
