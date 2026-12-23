//! RE-007 compact retention with metadata-derived leverage.
#![forbid(unsafe_code)]
use std::collections::VecDeque;
use tables::*;

#[inline(never)]
pub fn default_leverage(asset: usize, meta: &Meta) -> Leverage {
    let info = if asset / 10_000 == meta.pdi {
        meta.universe.get(asset % 10_000)
    } else {
        None
    }
    .unwrap();
    let id = info.table;
    let mode = info.mode;
    let view = lookup(meta, id);
    let first = match view.tiers {
        Ordered::Small(rows) => rows.front().map(|r| &r.1),
        Ordered::Large(tree) => tree.first_key_value().map(|r| r.1),
    };
    let value = first.map_or(3, |tier| u32::from(tier.maximum.min(20)));
    if mode == Mode::Normal {
        Leverage::Cross(value)
    } else {
        Leverage::Isolated(value, 0)
    }
}

#[repr(C)]
pub struct Entry {
    pub leverage: Leverage,
    pub a: u64,
    pub opaque: [u64; 3],
    pub b: u64,
    pub tail: u64,
}

impl Entry {
    #[inline(never)]
    pub fn is_default(&self, _user: [u8; 20], asset: usize, meta: &Meta) -> bool {
        if self.a | self.b != 0 {
            return false;
        }
        let current = self.leverage;
        let same = |other: &Leverage| current == *other;
        same(&default_leverage(asset, meta))
    }
}

mod compact {
    use super::*;
    fn retain(
        rows: &mut VecDeque<(usize, Entry)>,
        mut keep: impl FnMut(&usize, &mut Entry) -> bool,
    ) {
        rows.retain_mut(|(k, t)| keep(k, t));
    }

    pub fn prune(rows: &mut VecDeque<(usize, Entry)>, user: &[u8; 20], meta: &Meta) {
        retain(rows, |k, t| !t.is_default(*user, *k, meta));
    }
}
pub use compact::prune;
#[cfg(probe)]
fn main() {
    std::hint::black_box(default_leverage as fn(usize, &Meta) -> Leverage);
    std::hint::black_box(Entry::is_default as fn(&Entry, [u8; 20], usize, &Meta) -> bool);
    std::hint::black_box(prune as fn(&mut VecDeque<(usize, Entry)>, &[u8; 20], &Meta));
}

#[cfg(test)]
mod cases;
