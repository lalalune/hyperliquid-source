#![forbid(unsafe_code)]
//! Access to the first perp dex, in a crate of its own: it uses its own copy of the error's drop glue.
use ext::{Clearinghouse, Error};
pub trait Dexes {
    fn first_dex(&self) -> Result<&Clearinghouse, Error>;
    fn main_dex(&self) -> &Clearinghouse;
}
impl Dexes for Vec<Clearinghouse> {
    fn first_dex(&self) -> Result<&Clearinghouse, Error> { self.get(0).ok_or(Error::NoDex) }
    fn main_dex(&self) -> &Clearinghouse { self.first_dex().unwrap() }
}
