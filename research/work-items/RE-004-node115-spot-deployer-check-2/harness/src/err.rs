//! Error of the state code: 0x70 bytes, tag u16 at +0, `Ok` niche 0x1a2. Only the variants used here carry their meaning.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u64; 13]) = 0,
    InvalidSpot(usize) = 0x66,
    NoDeployedToken(&'static str) = 0xee,
    NotTokenDeployer = 0xef,
    InvalidToken = 0xfa,
    SpotOutOfRange(usize) = 0x154,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); std::mem::size_of::<L1Error>()];
