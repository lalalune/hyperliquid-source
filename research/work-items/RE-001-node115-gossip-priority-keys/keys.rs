#![forbid(unsafe_code)]
use model::RmpErr;

pub enum Field {
    Enabled,
    IpToOverrideIndex,
    Ignore,
}

#[inline(never)]
fn visit_bytes(key: &[u8]) -> Result<Field, RmpErr> {
    match key {
        b"enabled" => Ok(Field::Enabled),
        b"ip_to_override_index" => Ok(Field::IpToOverrideIndex),
        _ => Ok(Field::Ignore),
    }
}

// Supply the length domain and bounds check seen in the MessagePack caller.
// Only the private visitor is compared.
pub fn from_prefix(input: &[u8], length: u32) -> Result<Field, RmpErr> {
    visit_bytes(&input[..length as usize])
}
