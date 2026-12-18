use serde::{Serialize, Serializer};
pub struct Amount(f64);
impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&amount::format_amount(self.0))
    }
}
#[no_mangle]
pub fn ntls(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    rows: &Vec<(u8, Amount)>,
) -> serde_json::Result<()> {
    s.collect_seq(rows)
}
#[no_mangle]
pub fn name(s: &mut serde_json::Serializer<&mut Vec<u8>>, name: &str) -> serde_json::Result<()> {
    s.serialize_str(name)
}
#[no_mangle]
pub fn describe(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    name: &str,
) -> serde_json::Result<()> {
    s.collect_str(name)
}
