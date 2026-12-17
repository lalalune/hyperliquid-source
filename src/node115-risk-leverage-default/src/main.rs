//! Clean-room reconstruction of node 115 FDE 0x448b970 (93 B): is a per-asset user
//! entry at its default (two zero fields and leverage equal to the perp default)?
//! Names and field meanings are inferred.
#![forbid(unsafe_code)]
use std::hint::black_box;

/// Two-variant leverage; rustc widens the tag to u32 (target: tag +0, leverage +4, raw +8).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Leverage {
    Cross { leverage: u32 },
    Isolated { leverage: u32, raw_usd: i64 },
}

/// Opaque stand-in for the perp metadata read by node 115 0x420adb0 (assets lane).
pub struct PerpMeta {
    pub w: [u64; 12],
}

/// Stand-in for 0x420adb0 (registered in the assets lane); only its ABI matters here.
#[inline(never)]
pub fn default_leverage(asset: u64, meta: &PerpMeta) -> Leverage {
    let w = black_box(meta.w[(asset % 12) as usize]);
    if w & 1 == 0 { Leverage::Cross { leverage: w as u32 } } else { Leverage::Isolated { leverage: 3, raw_usd: w as i64 } }
}

/// 64-byte map value: leverage at +0, two u64 fields checked for zero (+0x10, +0x30).
pub struct AssetEntry {
    pub leverage: Leverage,
    pub a: u64,
    pub w1: [u64; 3],
    pub b: u64,
    pub w2: u64,
}

impl AssetEntry {
    #[inline(never)]
    pub fn is_default(&self, _user: [u8; 20], asset: u64, meta: &PerpMeta) -> bool {
        if (self.a | self.b) != 0 {
            return false;
        }
        let cur = self.leverage;
        // The comparison is a function of its own, as in a closure passed to an adapter.
        let same = |default: &Leverage| cur == *default;
        same(&default_leverage(asset, meta))
    }
}

fn main() {
    let meta = PerpMeta { w: black_box([5; 12]) };
    let e = AssetEntry { leverage: black_box(Leverage::Cross { leverage: 3 }), a: black_box(0), w1: [0; 3], b: black_box(0), w2: 0 };
    let f = black_box(AssetEntry::is_default as fn(&AssetEntry, [u8; 20], u64, &PerpMeta) -> bool);
    black_box(f(&e, black_box([1; 20]), black_box(7), &meta));
    black_box(e.is_default(black_box([2; 20]), black_box(8), &meta));
}
