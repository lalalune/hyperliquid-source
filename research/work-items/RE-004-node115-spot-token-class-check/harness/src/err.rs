//! Error of the state code: 0x70 bytes, tag u16 at +0, `Ok` niche 0x1a2. Only the variants used here carry their meaning.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Text(String) = 1,
    Texts(Vec<String>) = 2,
    Other(Box<dyn std::error::Error + Send + Sync>) = 3,
    TwoTexts(String, String) = 4,
    InvalidSpot(usize) = 0x66,
    InvalidToken = 0xfa,
    SpotOutOfRange(usize) = 0x154,
    NotAllowed(&'static str) = 0x191,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); std::mem::size_of::<L1Error>()];
