pub use crate::map::AssetMap;
use crate::meta::{default_leverage, Leverage, Meta};

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    pub leverage: Leverage,
    pub size: i64,
    pub words: [u64; 5],
}

/// What a margin row needs from a position.
pub struct Held {
    pub leverage: u32,
    pub size: i64,
    pub unused: u64,
}

#[repr(C)]
pub struct Account {
    pub positions: AssetMap<Position>,
    pub rest: [u64; 11],
}

impl Account {
    pub fn position(&self, asset: u64, meta: &Meta) -> Held {
        match self.positions.get(&asset) {
            Some(p) => Held {
                leverage: p.leverage.value(),
                size: p.size,
                unused: 0,
            },
            None => Held {
                leverage: default_leverage(asset, meta).value(),
                size: 0,
                unused: 0,
            },
        }
    }
}
