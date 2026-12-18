//! RE-010 #3920. Projection of resolved OI cap writes, MIT.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
use map::L1Map;
#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Schema {
    pad: [u64; 6],
    caps: L1Map<u64, u64>,
}
#[repr(C)]
pub struct House {
    pad: [u8; 0x378],
    kind: u64,
    rest: [u8; 0x120],
    schema: Box<Schema>,
    tail: [u8; 0x68],
}
#[inline(never)]
pub fn apply(houses: &mut [House], updates: L1Map<u64, Option<u64>>) {
    #[cfg(direct_iter)]
    let mut iter = updates.iter();
    #[cfg(not(direct_iter))]
    let mut iter = updates.iter().into_iter();
    while let Some((&asset, &cap)) = take(&mut iter) {
        let ch = clearinghouses::lookup(houses, (asset / 10000) as usize);
        if ch.kind == 1 << 63 {
            continue;
        }
        match cap {
            Some(n) => {
                put(&mut ch.schema.caps, asset, n);
            }
            None => {
                erase(&mut ch.schema.caps, &asset);
            }
        }
    }
}
#[inline(never)]
fn put(m: &mut L1Map<u64, u64>, k: u64, v: u64) {
    m.insert(k, v);
}
#[inline(never)]
fn erase(m: &mut L1Map<u64, u64>, k: &u64) {
    m.remove(k);
}

#[inline(never)]
fn step<'a>(
    it: &mut std::collections::btree_map::Iter<'a, u64, Option<u64>>,
) -> Option<(&'a u64, &'a Option<u64>)> {
    it.next()
}
fn main() {
    std::hint::black_box(
        std::collections::btree_map::IntoIter::<u64, Option<u64>>::next as *const (),
    );
    std::hint::black_box(apply as *const ());
}

fn take<'a>(iter: &mut map::Iter<'a, u64, Option<u64>>) -> Option<(&'a u64, &'a Option<u64>)> {
    match iter {
        map::Iter::Small(i) => i.next().map(|(k, v)| (k, v)),
        map::Iter::Large(i) => step(i),
    }
}

// Synthetic storage, with routing and transition expectations from #115.
#[cfg(test)]
mod tests {
    use super::*;

    fn house(kind: u64) -> House {
        House {
            pad: [0; 0x378],
            kind,
            rest: [0; 0x120],
            schema: Box::new(Schema { pad: [0; 6], caps: L1Map::new() }),
            tail: [0; 0x68],
        }
    }

    #[test]
    fn route_and_clear() {
        let mut h = [house(1 << 63), house(0), house(1)];
        let rows = [(9999, Some(3)), (10000, Some(4)), (19999, Some(0)), (20000, Some(5))];
        apply(&mut h, L1Map::Small(rows.into()));
        assert!(h[0].schema.caps.is_empty());
        assert_eq!(h[1].schema.caps.get(&10000), Some(&4));
        assert_eq!(h[1].schema.caps.get(&19999), Some(&0));
        assert_eq!(h[2].schema.caps.get(&20000), Some(&5));
        let changes = [(10000, None), (10001, None), (19999, Some(99))];
        apply(&mut h, L1Map::Large(changes.into()));
        assert_eq!(h[1].schema.caps.len(), 1);
        assert_eq!(h[1].schema.caps.get(&19999), Some(&99));
        assert_eq!(h[2].schema.caps.get(&20000), Some(&5));
        apply(&mut [], L1Map::new());
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn rejects_index_at_len() {
        apply(&mut [house(0)], L1Map::Small([(10000, None)].into()));
    }
}
