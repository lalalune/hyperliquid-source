//! Access to one dex. The unwrap has to stay at line 11, column 29, the place that the node reports.
use super::{Dex, Registry};
use crate::error::Error as E;

impl Registry {
    /// Panics with error 0x156 if there is no such dex.
    pub fn get(&self, index: usize) -> &Dex {
        let dex = self.dexes.get(index);

        // Not moved:
        dex.ok_or(E::NoDex).unwrap()
    }
}
