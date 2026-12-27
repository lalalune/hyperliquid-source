//! Applies a change of the reference oracle settings (node #115 0x42096d0). MIT.
#![allow(dead_code)]
use base::{keep, L1Map};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A 16-byte key of two ordered variants: the tag, then the number, then the byte.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Short(u8),
    Long(u64, u8),
}

/// Three values and a spare one, which stands for "no change".
#[derive(Clone, Copy)]
pub enum Mode {
    First,
    Second,
    Third,
}
/// Changes of a setting: serialized with the keys m (mode), n (interval), r (weight), k and c, each only when present.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ReferenceOracleConfigChange {
    interval: Option<u64>,
    weight: Option<f64>,
    k: Option<bool>,
    c: Option<bool>,
    mode: Option<Mode>,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ReferenceOracleConfig {
    interval: u64,
    weight: f64,
    mode: Mode,
    k: bool,
    c: bool,
}
/// The changes per key over a common setting.
#[repr(C)]
pub struct ReferenceOracleConfigs {
    overrides: L1Map<Key, ReferenceOracleConfigChange>,
    default: ReferenceOracleConfig,
}
impl ReferenceOracleConfigChange {
    fn over(&self, base: &ReferenceOracleConfig) -> ReferenceOracleConfig {
        ReferenceOracleConfig {
            mode: self.mode.unwrap_or(base.mode),
            interval: self.interval.unwrap_or(base.interval),
            weight: self.weight.unwrap_or(base.weight),
            k: self.k.unwrap_or(base.k),
            c: self.c.unwrap_or(base.c),
        }
    }
    fn is_empty(&self) -> bool {
        let change = *self;
        change.mode.is_none() && change.interval.is_none() && change.weight.is_none() && change.k.is_none() && change.c.is_none()
    }
}
/// A present field replaces the common setting. For a key, an empty change removes the entry, any other change replaces it.
#[inline(never)]
pub fn apply_changes(configs: &mut ReferenceOracleConfigs, default: &ReferenceOracleConfigChange, changes: L1Map<Key, ReferenceOracleConfigChange>) {
    configs.default = default.over(&configs.default);
    for (key, change) in changes {
        if change.is_empty() {
            configs.overrides.remove(&key);
        } else {
            configs.overrides.insert_direct(key, change);
        }
    }
}
/// Second user of the map iterator.
#[inline(never)]
pub fn walk(rows: L1Map<Key, ReferenceOracleConfigChange>) {
    for row in rows {
        std::hint::black_box(&row);
    }
}
fn main() {
    keep(apply_changes as fn(&mut ReferenceOracleConfigs, &ReferenceOracleConfigChange, L1Map<Key, ReferenceOracleConfigChange>));
    keep(L1Map::<Key, ReferenceOracleConfigChange>::insert_direct as fn(&mut L1Map<Key, ReferenceOracleConfigChange>, Key, ReferenceOracleConfigChange) -> _);
    keep(L1Map::<Key, ReferenceOracleConfigChange>::remove as fn(&mut L1Map<Key, ReferenceOracleConfigChange>, &Key) -> _);
    keep(walk as fn(L1Map<Key, ReferenceOracleConfigChange>));
}
