//! MIT. A minimal build context for the licensed Rust 1.95 B-tree split helpers.
//! No captured implementation or machine bytes are included.
#[path = "../RE-009-node115-abci-history-split-off/probe/alloc.rs"]
mod allocator;
use std::collections::BTreeMap;

#[inline(never)]
pub fn exercise(pairs: Vec<(u64, [u8; 32])>, key: u64) {
    let mut map: BTreeMap<_, _> = pairs.into_iter().collect();
    let mut upper = map.split_off(&key);
    map.append(&mut upper);
    std::hint::black_box(map);
}
fn main() {
    std::hint::black_box(exercise as fn(_, _));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_boundaries_and_rejoin() {
        for n in [0, 1, 5, 6, 10, 11, 12, 31, 32, 49, 50, 51, 121, 144, 1024] {
            for base in [0, 1u64 << 63, u64::MAX - 4096] {
                let rows: Vec<(u64, [u8; 32])> = (0..n).map(|i| {
                    let k = base + 2*i;
                    (k, std::array::from_fn(|j| (k.rotate_left(j as u32) as u8).wrapping_add(j as u8)))
                }).collect();
                for key in [0, base, base+1, base+n, base+2*n, u64::MAX] {
                    let mut map: BTreeMap<_, _> = rows.iter().rev().copied().collect();
                    let mut upper = map.split_off(&key);
                    assert_eq!(map.iter().map(|(&k,&v)|(k,v)).collect::<Vec<_>>(), rows.iter().copied().filter(|r|r.0<key).collect::<Vec<_>>());
                    assert_eq!(upper.iter().map(|(&k,&v)|(k,v)).collect::<Vec<_>>(), rows.iter().copied().filter(|r|r.0>=key).collect::<Vec<_>>());
                    map.append(&mut upper);
                    assert!(upper.is_empty());
                    assert_eq!(map.into_iter().collect::<Vec<_>>(), rows);
                }
            }
        }
    }
}
