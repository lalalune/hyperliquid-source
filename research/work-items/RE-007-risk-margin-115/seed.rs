// SPDX-License-Identifier: MIT
//! Custom table 50 at #115 VA 0x3c41b70.
#![forbid(unsafe_code)]
use std::{
    collections::{BTreeMap, VecDeque},
    sync::LazyLock,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use shared::*;

static BUILTIN: LazyLock<[Curve; 256]> = LazyLock::new(builtin);

#[inline(always)]
fn gather<T: IntoIterator<Item = (u32, Table)>>(iter: T) -> Map<u32, Table> {
    let mut rows: Vec<_> = iter.into_iter().collect();
    sort_rows(&mut rows);
    dedup(&mut rows);
    finish(rows)
}
#[inline(always)]
fn finish(rows: Vec<(u32, Table)>) -> Map<u32, Table> {
    if rows.len() > 64 {
        Map::Large(rows.into_iter().collect())
    } else {
        let mut deque = VecDeque::from(rows);
        deque.shrink_to_fit();
        Map::Small(deque)
    }
}
#[inline(never)]
pub fn seed(meta: usize) -> Map<u32, Table> {
    let mut tables = BTreeMap::new();
    tables.insert(
        50,
        owned(View {
            name: "",
            tiers: &BUILTIN[50],
            meta,
        }),
    );
    gather(tables)
}
// Keep distinct users of the map operations that are shared with registration.
// These are code-generation context hypotheses. None changes the seed input.
fn more(m: &mut BTreeMap<u32, Table>, k: u32, v: Table) {
    m.insert(k, v);
}
fn trim(d: &mut VecDeque<(u32, Table)>, len: usize) {
    d.shrink_to(len)
}
fn grow(m: BTreeMap<u32, Table>) -> Vec<(u32, Table)> {
    m.into_iter().collect()
}
fn promote(m: Vec<(u32, Table)>) -> BTreeMap<u32, Table> {
    m.into_iter().collect()
}
fn consume<K, V>(items: BTreeMap<K, V>, each: fn((K, V))) {
    for item in items {
        each(item);
    }
}
fn main() {
    std::hint::black_box((
        seed as *const (),
        std::ptr::drop_in_place::<BTreeMap<u32, Table>> as *const (),
        consume::<u64, Tier> as *const (),
        dedup::<u32, Table> as *const (),
        more as *const (),
        trim as *const (),
        grow as *const (),
        promote as *const (),
    ));
}
fn dedup<K: Ord, V>(rows: &mut Vec<(K, V)>) {
    rows.dedup_by(|a, b| {
        if a.0 == b.0 {
            // The key is included in both 72-byte exchanges at 0x3d998c1.
            #[cfg(value_only)]
            std::mem::swap(&mut a.1, &mut b.1);
            #[cfg(not(value_only))]
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: u32, meta: usize) -> (u32, Table) {
        (
            key,
            owned(View {
                name: "synthetic",
                tiers: &BUILTIN[50],
                meta,
            }),
        )
    }

    #[test]
    fn builtin_projection() {
        for (id, map) in BUILTIN.iter().enumerate() {
            let Map::Small(d) = map else { panic!() };
            if id == 0 {
                assert!(d.is_empty());
                continue;
            }
            assert_eq!(d.len(), 1);
            assert_eq!(d[0].0, 0);
            assert_eq!(d[0].1.upper, None);
            assert_eq!(d[0].1.deduction, 0);
            assert_eq!(d[0].1.leverage.get() as usize, id);
        }
    }

    #[test]
    fn key_50_owns_a_copy_and_preserves_metadata() {
        for meta in [0, 1, usize::MAX] {
            let Map::Small(mut entries) = seed(meta) else {
                panic!()
            };
            assert_eq!((entries.len(), entries.capacity()), (1, 1));
            let (key, table) = entries.pop_front().unwrap();
            assert_eq!(key, 50);
            assert_eq!(table.name, "");
            assert_eq!(table.meta, meta);
            let Map::Small(mut tiers) = table.tiers else {
                panic!()
            };
            let Map::Small(original) = &BUILTIN[50] else {
                panic!()
            };
            assert_ne!(
                tiers.as_slices().0.as_ptr(),
                original.as_slices().0.as_ptr()
            );
            assert_eq!(tiers.len(), 1);
            let (lower, tier) = tiers.pop_front().unwrap();
            assert_eq!(
                (lower, tier.leverage.get(), tier.deduction, tier.upper),
                (0, 50, 0, None)
            );
            assert_eq!(original.len(), 1);
        }
    }

    #[test]
    fn general_conversion_hypothesis() {
        let Map::Small(rows) = gather([row(2, 3), row(1, 1), row(2, 4)]) else {
            panic!()
        };
        assert_eq!(
            rows.iter().map(|(k, t)| (*k, t.meta)).collect::<Vec<_>>(),
            [(1, 1), (2, 4)]
        );
        for len in [0, 1, 20, 21, 63, 64, 65] {
            let entries = gather((0..len).rev().map(|k| row(k, k as usize)));
            match entries {
                Map::Small(d) => {
                    assert!(len <= 64);
                    assert_eq!(d.len(), len as usize);
                    assert!(d.iter().map(|x| x.0).eq(0..len));
                }
                Map::Large(tree) => {
                    assert_eq!(len, 65);
                    assert!(tree.keys().copied().eq(0..len));
                }
            }
        }
    }
}
