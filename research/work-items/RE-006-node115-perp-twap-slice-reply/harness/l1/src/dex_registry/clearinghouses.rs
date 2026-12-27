//! Clearinghouse of the exchange an asset belongs to. The node reports 11:29 of this file when there is none. MIT.
use crate::slice::{Dex, Fault};
#[repr(transparent)]
pub struct Dexes(pub Vec<Dex>);
impl Dexes {
    #[inline]
    pub fn of(&self, asset: usize) -> &Dex {
        let missing = Fault::NoDex;
        let found = self.0.get(asset / 10_000);
        found
            .ok_or(missing).unwrap()
    }
}
