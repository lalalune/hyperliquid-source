//! Action errors. Only the values that these functions use are listed.
use crate::User;

/// 0x70 bytes, tag first. The ok value of `Result<(), Error>` is 0x1a2.
#[repr(u16)]
pub enum Error {
    Wide([u128; 6]) = 0,
    Asset(u64) = 0x66,
    NotDeployer = 0xef,
    Spot(&'static str) = 0xee,
    Genesis(&'static str) = 0xf9,
    Token = 0xfa,
    Frozen = 0x101,
    Disabled = 0x10a,
    Boxed(Box<dyn std::error::Error>) = 0x150,
    Text(String) = 0x151,
    Texts(Vec<String>) = 0x152,
    Amount(u64) = 0x154,
    Length(User) = 0x158,
    NotFrozen = 0x170,
    Outcome(&'static str) = 0x191,
    Last = 0x1a1,
}
pub type Status = Result<(), Error>;
const _: [(); 0x70] = [(); size_of::<Status>()];
