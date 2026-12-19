//! Clean-room model of two per-asset setting writers of a perp dex at node #115 0x448d090 and 0x448c930 (MIT).
//! Type, field and function names are stand-ins; only the offsets, widths and control flow are evidenced.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use indexmap::map::{Entry, IndexMap};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Three-valued mode byte. Node #115 callers pass 0..=2, and 3 ends their input iteration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Mode {
    A = 0,
    B = 1,
    C = 2,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limit {
    pub value: f64,
    pub mode: Mode,
}

/// 32-byte map value: limit at +0 (mode at +8), optional timestamp at +0x10 (date 0 = None).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AssetSetting {
    pub limit: Limit,
    pub until: Option<NaiveDateTime>,
}

impl Default for AssetSetting {
    fn default() -> Self {
        AssetSetting { limit: Limit { value: 1.0, mode: Mode::B }, until: None }
    }
}

/// Only the unit variant 0xf3 is produced here; Ok(()) takes the next free tag, 0x1a2.
#[repr(u16)]
pub enum DexError {
    Message(String) = 0,
    NotDeployed = 0xf3,
    Last = 0x1a1,
}

/// 0x510-byte per-dex record. Only +0x378 and the map at +0x3c0 are read.
#[repr(C)]
pub struct PerpDex {
    _before: [u64; 111],
    pub deployer: Option<String>,
    _gap: [u64; 6],
    pub settings: IndexMap<u64, AssetSetting>,
    _after: [u64; 33],
}

impl PerpDex {
    pub fn new(deployer: Option<String>) -> Self {
        PerpDex { _before: [0; 111], deployer, _gap: [0; 6], settings: IndexMap::new(), _after: [0; 33] }
    }

    /// 0x448d090: change only the mode; leaving A caps the value at 3. A default entry is removed.
    #[inline(never)]
    pub fn set_mode(&mut self, asset: u64, mode: Mode) -> Result<(), DexError> {
        if self.deployer.is_none() {
            return Err(DexError::NotDeployed);
        }
        let mut entry = match self.settings.entry(asset) {
            Entry::Occupied(o) => o,
            Entry::Vacant(v) => v.insert_entry(AssetSetting::default()),
        };
        let s = entry.get_mut();
        if s.limit.mode != mode {
            s.limit.mode = mode;
            s.until = None;
            if mode != Mode::A {
                s.limit.value = s.limit.value.min(3.0);
            }
        }
        if *s == AssetSetting::default() {
            entry.swap_remove_entry();
        }
        Ok(())
    }

    /// 0x448c930: replace value, mode and timestamp unless value and mode are unchanged. A default entry is removed.
    #[inline(never)]
    pub fn set(&mut self, asset: u64, value: f64, mode: Mode, until: &Option<NaiveDateTime>) -> Result<(), DexError> {
        if self.deployer.is_none() {
            return Err(DexError::NotDeployed);
        }
        let mut entry = match self.settings.entry(asset) {
            Entry::Occupied(o) => o,
            Entry::Vacant(v) => v.insert_entry(AssetSetting::default()),
        };
        let s = entry.get_mut();
        if (s.limit.value, s.limit.mode) != (value, mode) {
            *s = AssetSetting { limit: Limit { value, mode }, until: *until };
        }
        if *s == AssetSetting::default() {
            entry.swap_remove_entry();
        }
        Ok(())
    }
}

/// Other users of u64-keyed maps. In node #115 the SipHash helper 0x47172c0 is shared and called, not inlined;
/// these instantiations reproduce that. They are harness scaffolding and not claimed.
#[inline(never)]
fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

fn main() {
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(AssetSetting, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let a: fn(&mut PerpDex, u64, Mode) -> Result<(), DexError> = PerpDex::set_mode;
    let b: fn(&mut PerpDex, u64, f64, Mode, &Option<NaiveDateTime>) -> Result<(), DexError> = PerpDex::set;
    black_box((a, b));
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn when() -> Option<NaiveDateTime> {
        NaiveDate::from_ymd_opt(2026, 1, 2).unwrap().and_hms_opt(3, 4, 5)
    }

    #[test]
    fn layout_matches_node() {
        assert_eq!(std::mem::size_of::<AssetSetting>(), 0x20);
        assert_eq!(std::mem::size_of::<PerpDex>(), 0x510);
        assert_eq!(std::mem::offset_of!(PerpDex, deployer), 0x378);
        assert_eq!(std::mem::offset_of!(PerpDex, settings), 0x3c0);
    }

    #[test]
    fn undeployed_dex_is_rejected() {
        let mut d = PerpDex::new(None);
        assert!(matches!(d.set_mode(7, Mode::A), Err(DexError::NotDeployed)));
        assert!(matches!(d.set(7, 2.0, Mode::A, &None), Err(DexError::NotDeployed)));
        assert!(d.settings.is_empty());
    }

    #[test]
    fn mode_change_caps_and_default_is_dropped() {
        let mut d = PerpDex::new(Some(String::from("x")));
        assert!(d.set(7, 5.0, Mode::A, &when()).is_ok());
        assert_eq!(d.settings[&7], AssetSetting { limit: Limit { value: 5.0, mode: Mode::A }, until: when() });
        assert!(d.set_mode(7, Mode::C).is_ok());
        assert_eq!(d.settings[&7], AssetSetting { limit: Limit { value: 3.0, mode: Mode::C }, until: None });
        assert!(d.set(7, 1.0, Mode::B, &None).is_ok());
        assert!(d.settings.is_empty());
        assert!(d.set_mode(9, Mode::B).is_ok());
        assert!(d.settings.is_empty());
    }

    #[test]
    fn unchanged_limit_keeps_timestamp() {
        let mut d = PerpDex::new(Some(String::new()));
        assert!(d.set(3, 2.0, Mode::A, &when()).is_ok());
        assert!(d.set(3, 2.0, Mode::A, &None).is_ok());
        assert_eq!(d.settings[&3].until, when());
    }
}
