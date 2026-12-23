#[allow(dead_code)]
#[derive(Clone, Copy)]
#[repr(u16)]
pub enum LookupResult {
    Pad([u128; 6]) = 0,
    Unknown = 0x156,
    Found(*const u8) = 0x1a2,
}
