//! Copy of the RE-004 perp-amount view (src/node115-assets/src/perp_amounts.rs, MIT) without inline(never).
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pdi(pub u64);
#[derive(Clone, Copy)]
pub struct PerpAsset(pub u64);
impl PerpAsset {
    pub fn split(self) -> (Pdi, u64) {
        (Pdi(self.0 / 10_000), self.0 % 10_000)
    }
}
#[derive(Clone, Copy)]
pub struct Szi(pub i64);

pub static DECIMAL_DIVISORS: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
};

#[repr(C)]
pub struct AmountAsset {
    pub name: String,
    opaque: [u8; 5],
    pub sz_decimals: u8,
}

#[repr(C)]
pub struct AmountRow {
    pub asset: PerpAsset,
    pub amount: Szi,
    opaque: Cell<u64>,
}

#[repr(C)]
pub struct AmountMeta {
    universe: Vec<AmountAsset>,
    opaque: [u64; 7],
    pdi: Pdi,
}

impl AmountMeta {
    fn lookup(&self, asset: PerpAsset) -> Option<&AmountAsset> {
        let (pdi, index) = asset.split();
        if pdi != self.pdi {
            return None;
        }
        self.universe.get(index as usize)
    }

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
                        self.lookup(row.asset).unwrap();
                    }
                    (name, 0.0)
                }
            })
            .collect()
    }
}
