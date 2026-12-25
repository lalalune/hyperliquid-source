// Count comparisons on the left spine without accessing the private node layout.
use std::cell::Cell;
use std::collections::BTreeMap;
thread_local! { static COUNT: Cell<u64> = const { Cell::new(0) }; }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Key(u64);
impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        COUNT.set(COUNT.get() + 1);
        self.0.cmp(&other.0)
    }
}
impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
type Map = BTreeMap<Key, [u8; 32]>;
fn depth(map: &Map) -> u64 {
    COUNT.set(0);
    assert!(map.get(&Key(0)).is_none());
    COUNT.get().checked_sub(1).unwrap()
}
use node115_abci::apply_block_115::HistoryMapRepr;
fn descriptor(m: &Map) -> HistoryMapRepr {
    let rows = m.iter().map(|(k, v)| (k.0, *v));
    if m.len() < 32 {
        HistoryMapRepr::VecDeque {
            cap: m.len() as u64,
            head: 0,
            entries: rows.collect(),
        }
    } else {
        HistoryMapRepr::BTree {
            height: depth(m),
            has_root: true,
            entries: rows.collect(),
        }
    }
}

// Exact search terminates early at an internal separator. Searching
// immediately below that key continues into the child. At a leaf both
// searches compare the same number of keys.
fn leaves(map: &Map) -> Vec<u8> {
    let mut counts = vec![0];
    for &k in map.keys() {
        COUNT.set(0);
        assert!(map.contains_key(&k));
        let exact = COUNT.get();
        COUNT.set(0);
        assert!(!map.contains_key(&Key(k.0 - 1)));
        if COUNT.get() > exact {
            counts.push(0);
        } else {
            *counts.last_mut().unwrap() += 1;
        }
    }
    counts
}
fn main() {
    let mut accepted = 0;
    let mut recovered = 0;
    for n in [144, 200, 300, 400] {
        for order in 0..3 {
            let mut map = Map::new();
            for i in 0..n {
                let k = match order {
                    0 => i,
                    1 => n - 1 - i,
                    _ => i * 37 % n,
                };
                map.insert(Key(2 * k + 2), [k as u8; 32]);
            }
            assert_eq!(depth(&map), 2);
            let initial = descriptor(&map);
            let shape = leaves(&map);
            println!("n={n} order={order} counts={shape:?}");
            for cut in 0..=n {
                let mut a = map.clone();
                let key = 2 * cut + 2 - (cut % 2);
                let b = a.split_off(&Key(key));
                let mut model = initial.clone();

                if initial.clone().split_known_shape(key).is_none() {
                    recovered += 1;
                }
                let out = model.split_with_leaf_counts(key, &shape).unwrap();
                assert_eq!(model, descriptor(&a));
                assert_eq!(out.kept, descriptor(&b));
                assert_eq!(out.btree_drain_steps, if cut < 32 { 0 } else { cut });
                accepted += 1;
            }
        }
    }
    println!("accepted={accepted} previously_deferred={recovered}");
    assert_eq!((accepted, recovered), (3144, 1566));
}
