//! The inputs of an oracle update of one builder-deployed dex.
use super::perp::Meta;
use super::{opaque, OraclePrices, Prices};
use std::mem::MaybeUninit;

#[derive(Clone, Copy)] #[repr(u8)] pub enum Kind { Spot, Mark, External }
/// Asset and price rows for each kind.
#[repr(C)] pub struct Inputs(pub [Vec<(u64, u64)>; 3]);
#[repr(C)] pub struct State([u64; 70]);
/// One dex: its metadata, its price state and, for a builder-deployed one, its name.
#[repr(C)] pub struct Dex { pub meta: Meta, pad: [u64; 30], pub state: State, pub name: Option<String> }
const _: () = assert!(std::mem::offset_of!(Dex, state) == 0x148 && std::mem::offset_of!(Dex, name) == 0x378);

/// 0x38b9f40: interface only.
#[inline(never)]
pub fn prices(state: &State, meta: &Meta) -> OraclePrices {
    let mut x = MaybeUninit::uninit();
    opaque(&raw const *state as *const u8);
    opaque(&raw const *meta as *const u8);
    opaque(x.as_mut_ptr() as *const u8);
    // SAFETY: never run.
    unsafe { x.assume_init() }
}
impl Inputs {
    /// All rows with their kind.
    pub fn rows(&self) -> impl Iterator<Item = (Kind, u64, u64)> + '_ {
        [Kind::Spot, Kind::Mark, Kind::External].into_iter().zip(&self.0)
            .flat_map(|(kind, rows)| rows.iter().map(move |&(asset, px)| (kind, asset, px)))
    }
}
