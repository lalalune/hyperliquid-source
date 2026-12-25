//! Dex registry. The node reports line 11, column 29 for the unwrap.
use crate::error::Error;
use super::Registry;
use super::Dex;

impl Registry {
    /// Dex of a perpetual asset: 10,000 asset numbers for each dex.
    pub fn of_asset(&self, asset: usize) -> &Dex {
        let index = asset / 10_000;
        let dex = self.dexes.get(index);
    dex.ok_or(Error::NoDex).unwrap()
    }
}
