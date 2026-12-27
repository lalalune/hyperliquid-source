//! Checks of the action, in a module and so in a codegen unit of their own.
use crate::State;
use errm::Error;
use ext::{resolve, Asset};
use std::collections::BTreeSet;

pub trait Length {
    fn length(&self) -> usize;
    fn limit(&self) -> usize {
        10_000
    }
}
impl<T> Length for BTreeSet<T> {
    fn length(&self) -> usize {
        self.len()
    }
}
/// At most 10,000 entries.
pub fn bounded<C: Length>(c: &C) -> Result<&C, Error> {
    if c.length() > c.limit() { Err(Error::E344) } else { Ok(c) }
}
pub fn asset(id: u32, ex: &State) -> Result<Asset, Error> {
    let a = resolve(id, &ex.dexs, &ex.spot)?;
    Ok(a)
}
fn no_spot(a: &Asset) -> Result<(), Error> {
    if let Asset::Spot(_) = a { Err(Error::E372) } else { Ok(()) }
}
pub fn perp(a: Asset) -> Result<usize, Error> {
    no_spot(&a)?;
    let (Asset::Perp(n) | Asset::Spot(n) | Asset::Other(n) | Asset::Fourth(n)) = a;
    Ok(n)
}
fn barred(asset: usize, ex: &State) -> bool {
    ex.dexs.get(asset / 10_000).f378.is_some()
}
/// The asset, unless its DEX has the optional state at +0x378.
pub fn plain(asset: usize, ex: &State) -> Result<usize, Error> {
    if barred(asset, ex) { Err(Error::E101(asset)) } else { Ok(asset) }
}
