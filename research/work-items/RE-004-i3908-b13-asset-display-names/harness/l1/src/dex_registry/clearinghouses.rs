//! Node 115 file l1/src/dex_registry/clearinghouses.rs: the dex lookup unwrap
//! reports :11:29 there. The other lines are not recovered.

use crate::names::{Dex, Dexes};

impl Dexes {



    pub fn dex(&self, pdi: usize) -> &Dex {
        self.get(pdi)      .unwrap()
    }
}
