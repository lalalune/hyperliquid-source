//! Signed perpetual amounts from node #115, fold 0x37bf640..0x37bf82b.
//! These views model only the observed fields. The logical PerpMeta type
//! does not promise the record layout used by this iterator.

use crate::pdi::{Pdi, PerpAsset};
use crate::qtys::{Szi, DECIMAL_DIVISORS};
use std::cell::Cell;

#[repr(C)]
pub struct AmountAsset {
    pub name: String,
    opaque: [u8; 5],
    pub sz_decimals: u8,
}

impl AmountAsset {
    pub fn new(name: String, sz_decimals: u8) -> Self {
        Self {
            name,
            opaque: [0; 5],
            sz_decimals,
        }
    }
}

#[repr(C)]
pub struct AmountRow {
    pub asset: PerpAsset,
    pub amount: Szi,
    // Unread at +16. Cell models the observed load order across allocation.
    opaque: Cell<u64>,
}

impl AmountRow {
    pub fn new(asset: PerpAsset, amount: Szi) -> Self {
        Self {
            asset,
            amount,
            opaque: Cell::new(0),
        }
    }
}

#[repr(C)]
pub struct AmountMeta {
    universe: Vec<AmountAsset>,
    opaque: [u64; 7],
    pdi: Pdi,
}

impl AmountMeta {
    pub fn new(pdi: Pdi, universe: Vec<AmountAsset>) -> Self {
        Self {
            universe,
            opaque: [0; 7],
            pdi,
        }
    }

    fn lookup(&self, asset: PerpAsset) -> Option<&AmountAsset> {
        let (pdi, index) = asset.split();
        if pdi != self.pdi {
            return None;
        }
        self.universe.get(index as usize)
    }

    /// Clone each name and convert the signed amount using all eight decimal bits.
    /// Missing metadata yields an empty name only for zero amounts.
    ///
    /// # Panics
    /// A nonzero amount requires a matching PDI and an in-range local index.
    #[inline(never)]
    pub fn named_amounts(&self, rows: &[AmountRow]) -> Vec<(String, f64)> {
        rows.iter()
            .map(|row| match self.lookup(row.asset) {
                Some(asset) => {
                    let name = asset.name.clone();
                    let value = if row.amount.0 == 0 {
                        0.0
                    } else {
                        let divisor = DECIMAL_DIVISORS[asset.sz_decimals as usize];
                        row.amount.0 as f64 / divisor
                    };
                    (name, value)
                }
                None => {
                    let name = String::new();
                    if row.amount.0 != 0 {
                        // Requiring metadata here reproduces the cold Option panic.
                        // ThinLTO folds this second lookup into the first.
                        self.lookup(row.asset).unwrap();
                    }
                    (name, 0.0)
                }
            })
            .collect()
    }
}
