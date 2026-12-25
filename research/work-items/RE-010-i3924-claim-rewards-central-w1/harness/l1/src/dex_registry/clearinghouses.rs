//! Dex row lookup (node 115 file l1/src/dex_registry/clearinghouses.rs, unwrap at 11:29).
//! The other lines of that file are not recovered.

use crate::err::L1Err;
use crate::state::{Dex, Dexes};

impl Dexes {
    pub fn row(&self, i: usize) -> &Dex {
        let found = self.lookup_row(i);

        let row = found    .unwrap();
        row
    }

    fn lookup_row(&self, i: usize) -> Result<&Dex, L1Err> {
        self.rows.get(i).ok_or(L1Err::NoDex)
    }
}
