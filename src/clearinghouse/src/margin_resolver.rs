//! Borrowed margin-table resolution at #115 0x3c43150.
//! This models the lookup before the first-tier/nonempty check.

use crate::margin_tiers::{TierRow, TierStorage};
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;
use std::sync::LazyLock;

// 0x38dfb50 starts with 256 empty maps. Its loop writes indices 1..=255.
// Only the first 50 entries can be selected by this resolver.
pub(crate) static BUILTINS: LazyLock<[TierStorage; 256]> = LazyLock::new(|| {
    std::array::from_fn(|i| {
        let mut rows = VecDeque::new();
        if let Some(leverage) = NonZeroU8::new(i as u8) {
            rows.push_back((
                0,
                TierRow {
                    // The initializer clears the first word. The second word is
                    // opaque and initialized locally, never interpreted here.
                    prefix: [0; 2],
                    deduction: 0,
                    leverage,
                },
            ));
        }
        TierStorage::Flat(rows)
    })
});

/// The name and its ownership are inferred from the three-word field and
/// the returned pointer/length pair. Metadata is passed through unchanged.
#[repr(C)]
pub struct StoredTable {
    pub name: String,
    pub tiers: TierStorage,
    pub metadata: u64,
}

pub enum CustomTables {
    /// Increasing unique table IDs in logical order.
    Flat(VecDeque<(u32, StoredTable)>),
    Tree(BTreeMap<u32, StoredTable>),
}

#[repr(C)]
pub struct Store {
    pub prefix: [u64; 6],
    pub custom: CustomTables,
    pub unknown: u64,
    pub default_metadata: u64,
}

#[repr(C)]
pub struct Resolved<'a> {
    pub name: &'a str,
    pub tiers: &'a TierStorage,
    pub metadata: u64,
}

#[inline(never)]
pub fn lookup(rows: &VecDeque<(u32, StoredTable)>, id: &u32) -> Result<usize, usize> {
    rows.binary_search_by(|(key, _)| key.cmp(id))
}

#[inline(always)]
fn get<'a>(store: &'a Store, key: &u32) -> Option<&'a StoredTable> {
    match &store.custom {
        CustomTables::Tree(tree) => tree.get(key),
        CustomTables::Flat(rows) => lookup(rows, key)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|(_, table)| table),
    }
}

fn builtin(metadata: u64, index: u8) -> Resolved<'static> {
    Resolved {
        metadata,
        name: "",
        tiers: &BUILTINS[index as usize],
    }
}

fn custom(table: &StoredTable) -> Resolved<'_> {
    Resolved {
        tiers: &table.tiers,
        metadata: table.metadata,
        name: &table.name,
    }
}

/// Built-in ID zero returns empty storage. A missing custom ID panics
/// at the equivalent of perp_meta.rs:247:72.
pub fn resolve(store: &Store, id: u32) -> Resolved<'_> {
    if id < 50 {
        builtin(store.default_metadata, id as u8)
    } else {
        let table = get(store, &id).unwrap();
        custom(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::margin_tiers::TierTable;

    fn store(custom: CustomTables) -> Store {
        Store {
            prefix: [0; 6],
            custom,
            unknown: 0,
            default_metadata: 17,
        }
    }

    fn entry(id: u32) -> (u32, StoredTable) {
        (
            id,
            StoredTable {
                name: format!("table {id}"),
                tiers: TierStorage::Tree(BTreeMap::new()),
                metadata: id.into(),
            },
        )
    }

    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Store, custom), 0x30);
        assert_eq!(offset_of!(Store, default_metadata), 0x58);
        assert_eq!(offset_of!(StoredTable, tiers), 0x18);
        assert_eq!(offset_of!(StoredTable, metadata), 0x38);
        assert_eq!(size_of::<StoredTable>(), 64);
        assert_eq!(size_of::<(u32, StoredTable)>(), 72);
        assert_eq!(size_of::<Resolved>(), 32);
        assert_eq!(offset_of!(Resolved, tiers), 16);
        assert_eq!(size_of::<[TierStorage; 256]>(), 8192);
    }

    #[test]
    fn zero_resolves_before_the_nonempty_check() {
        let s = store(CustomTables::Tree([entry(0), entry(49)].into()));
        let zero = resolve(&s, 0);
        assert!(zero.name.is_empty());
        assert_eq!(zero.metadata, 17);
        let empty = TierTable {
            prefix: [0; 2],
            tiers: zero.tiers,
        };
        assert!(std::panic::catch_unwind(|| empty.first_tier()).is_err());
        for id in 1..50 {
            let view = resolve(&s, id);
            assert!(view.name.is_empty());
            assert_eq!(view.metadata, 17);
            let table = TierTable {
                prefix: [0; 2],
                tiers: view.tiers,
            };
            assert_eq!(table.first_tier().leverage.get() as u32, id);
            assert_eq!(table.first_tier().deduction, 0);
        }
        assert!(std::panic::catch_unwind(|| resolve(&s, 50)).is_err());
    }

    #[test]
    fn custom_resolution_borrows_the_exact_record() {
        let mut ring = VecDeque::with_capacity(2);
        ring.push_back(entry(u32::MAX));
        ring.push_front(entry(50));
        assert!(!ring.as_slices().1.is_empty());
        let mut tree: BTreeMap<_, _> = (50..100).map(entry).collect();
        tree.extend([entry(u32::MAX)]);
        for tables in [CustomTables::Flat(ring), CustomTables::Tree(tree)] {
            let s = store(tables);
            for id in [50, u32::MAX] {
                let v = resolve(&s, id);
                assert_eq!(v.name, format!("table {id}"));
                assert_eq!(v.metadata, u64::from(id));
                let source = match &s.custom {
                    CustomTables::Tree(t) => &t[&id],
                    CustomTables::Flat(d) => &d[usize::from(id != 50)].1,
                };
                assert!(std::ptr::eq(v.tiers, &source.tiers));
                assert_eq!(v.name.as_ptr(), source.name.as_ptr());
            }
            assert!(std::panic::catch_unwind(|| resolve(&s, 100)).is_err());
        }
    }
}

#[path = "margin_owned.rs"]
mod owned;
