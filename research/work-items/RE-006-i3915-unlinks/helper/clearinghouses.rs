// Layout projection of the status carried by the grouped house lookup.
// Only InvalidPerpDex is constructed. Remaining payloads witness the
// width, alignment and nontrivial destruction. See RE-005-node115-error-drop-glue.
use super::{Context, House};
use std::fmt::{Debug, Formatter, Result};
#[repr(u16)]
pub(super) enum Error {
    Inactive([u128; 6]) = 0,
    E62(String) = 62,
    E82(String) = 82,
    E104(String) = 104,
    E134(String) = 134,
    E135(String) = 135,
    E189(String) = 189,
    E199(String) = 199,
    E215(u64, String) = 215,
    E216(u64, String) = 216,
    E240(String) = 240,
    E261(String, Vec<[u64; 2]>) = 261,
    E263(String) = 263,
    E265(String) = 265,
    InvalidPerpDex = 342,
    E352(u64, Nested) = 352,
    E367(String) = 367,
    E381(String) = 381,
}
#[repr(u8)]
pub(super) enum Nested {
    E36(Box<dyn std::error::Error + Send + Sync>) = 36,
    E0([u64; 9]) = 0,
}
impl Debug for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            Self::InvalidPerpDex => f.write_str("Invalid perp DEX"),
            _ => Err(std::fmt::Error),
        }
    }
}
const _: () = assert!(size_of::<Error>() == 0x70 && align_of::<Error>() == 16);
impl Context<'_> {
    #[inline(never)]
    #[allow(private_interfaces)]
    pub fn house_mut(&mut self, asset: usize) -> &mut House {
        self.houses
            .get_mut(asset / 10000)
            .ok_or(Error::InvalidPerpDex)
            .unwrap()
    }
}
