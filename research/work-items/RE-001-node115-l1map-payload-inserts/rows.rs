#![allow(dead_code)]
// MIT. Three layouts inferred from the copies and drops in #115.
#[path = "entry.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeMap, btree_map::IntoIter};

#[cfg(payload)]
type Body = (
    Option<u64>,
    ([u64; 4], Vec<u64>),
    ([u64; 2], Option<Vec<[u8; 32]>>),
    [u64; 11],
);
#[cfg(payload)]
type V = Result<(Body, [u64; 2]), Body>;

#[cfg(data)]
#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct V(
    Vec<[u64; 2]>,
    Vec<[u64; 2]>,
    Vec<[u64; 2]>,
    u64,
    Vec<Vec<u8>>,
);

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<u64, V>, key: u64, value: V) -> Option<V> {
    map.insert(key, value)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

// Expose the iterator and drop paths to ThinLTO.
#[unsafe(no_mangle)]
pub fn outer_step(i: &mut IntoIter<u64, V>) -> Option<(u64, V)> {
    i.next()
}

#[unsafe(no_mangle)]
pub fn outer_drop(m: BTreeMap<u64, V>) {
    drop(m)
}

#[unsafe(no_mangle)]
pub fn apply(m: L1Map<u64, V>) {
    drop(m)
}

#[unsafe(no_mangle)]
pub fn inner_step(i: &mut IntoIter<[u8; 20], [u32; 3]>) -> Option<([u8; 20], [u32; 3])> {
    i.next()
}

#[cfg(beat)]
pub struct V {
    members: L1Map<[u8; 20], [u32; 3]>,
    time: [u32; 3],
    index: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[cfg(payload)]
    fn value(n: u64) -> V {
        let body = (
            Some(n),
            ([n; 4], vec![n]),
            ([n; 2], Some(vec![[n as u8; 32]])),
            [n; 11],
        );
        if n % 2 == 0 {
            Ok((body, [n; 2]))
        } else {
            Err(body)
        }
    }

    #[cfg(data)]
    fn value(n: u64) -> V {
        V(vec![[n; 2]], vec![], vec![[n; 2]], n, vec![vec![n as u8]])
    }

    #[cfg(beat)]
    fn value(n: u64) -> V {
        V {
            members: L1Map::Large(BTreeMap::from([([n as u8; 20], [n as u32; 3])])),
            time: [n as u32; 3],
            index: n as u32,
        }
    }

    #[cfg(not(beat))]
    fn verify(v: V, n: u64) {
        assert_eq!(v, value(n));
    }

    #[cfg(beat)]
    fn verify(v: V, n: u64) {
        assert_eq!(v.time, [n as u32; 3]);
        assert_eq!(v.index, n as u32);
        let L1Map::Large(members) = v.members else {
            panic!()
        };
        assert_eq!(members[&[n as u8; 20]], [n as u32; 3]);
    }

    #[test]
    fn row_and_return_sizes() {
        #[cfg(payload)]
        let bytes = 216;
        #[cfg(data)]
        let bytes = 104;
        #[cfg(beat)]
        let bytes = 48;
        assert_eq!(size_of::<V>(), bytes);
        assert_eq!(size_of::<Option<V>>(), bytes);
        assert_eq!(size_of::<(u64, V)>(), bytes + 8);
    }

    #[test]
    fn wrapped_ring_hit_and_miss_at_limit() {
        let mut q: VecDeque<_> = (0..64).map(|i| (i, value(i))).collect();
        for i in 64..81 {
            q.pop_front();
            q.push_back((i, value(i)));
        }
        assert!(!q.as_slices().1.is_empty());
        let mut map = L1Map::Small(q);
        verify(add(&mut map, 18, value(3)).unwrap(), 18);
        assert!(matches!(&map, L1Map::Small(q) if q.len() == 64));
        assert!(add(&mut map, u64::MAX, value(4)).is_none());
        verify(add(&mut map, 18, value(6)).unwrap(), 3);
        verify(add(&mut map, u64::MAX, value(5)).unwrap(), 4);
        assert!(matches!(&map, L1Map::Large(t) if t.len() == 65));
    }

    #[test]
    fn demotion_before_lookup() {
        for len in [31, 32] {
            for k in [0, 1] {
                let mut map = L1Map::Large((1..=len).map(|i| (i, value(i))).collect());
                let old = add(&mut map, k, value(9));
                if k == 0 {
                    assert!(old.is_none())
                } else {
                    verify(old.unwrap(), 1)
                }
                assert_eq!(matches!(map, L1Map::Small(_)), len == 31);
                verify(add(&mut map, k, value(10)).unwrap(), 9);
            }
        }
    }
}

// Keep the shared tree rebalance out of bulk_push in the promotion probe.
#[cfg(promotion)]
#[unsafe(no_mangle)]
pub fn split(m: &mut BTreeMap<u64, V>, key: u64) -> BTreeMap<u64, V> {
    m.split_off(&key)
}

#[cfg(all(test, promotion))]
#[test]
fn sorted_runs_keep_last() {
    fn record(i: u32) -> V {
        let members = if i % 2 == 0 {
            L1Map::Large(BTreeMap::from([([0; 20], [i; 3])]))
        } else {
            L1Map::Small(std::collections::VecDeque::from([([1; 20], [i; 3])]))
        };
        V { members, time: [i; 3], index: i }
    }
    // Exercise collection directly. A well-formed L1Map already has unique keys.
    for n in [0, 1, 2, 11, 12, 64, 65, 256] {
        let rows: std::collections::VecDeque<_> = (0..n)
            .flat_map(|k| (0..3).map(move |i| (k, record(3 * k as u32 + i))))
            .collect();
        let mut tree: BTreeMap<_, _> = rows.into_iter().collect();
        assert_eq!(tree.len(), n as usize);
        for k in 0..n {
            assert_eq!(tree[&k].index, 3 * k as u32 + 2);
        }
        let right = split(&mut tree, n / 2);
        assert_eq!(tree.len(), (n / 2) as usize);
        assert!(right.keys().copied().eq(n / 2..n));
    }
}
