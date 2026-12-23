use serde::{Serialize, Serializer};

pub struct Validator([u8; 20]);

#[inline(never)]
fn address<S: Serializer>(
    scratch: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(hex::encode(scratch, bytes, false))
}
impl Serialize for Validator {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        address(&mut [0; 42], &self.0, serializer)
    }
}

#[derive(Serialize)]
pub struct Row {
    u: Validator,
    n: Round,
}

type Pretty<'a, 'b> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;

#[no_mangle]
pub fn write_row(row: &Row, s: &mut Pretty<'_, '_>) -> serde_json::Result<()> {
    row.serialize(s)
}
#[no_mangle]
pub fn write_round(row: &u64, s: &mut Pretty<'_, '_>) -> serde_json::Result<()> {
    row.serialize(s)
}
#[derive(Serialize)]
pub struct Round(u64);
#[path = "hex.rs"]
mod hex;
fn main() {
    std::hint::black_box(write_row as *const ());
}
