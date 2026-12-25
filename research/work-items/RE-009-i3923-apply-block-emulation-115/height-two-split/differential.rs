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
fn main() {
    let mut accepted = 0;
    let mut deferred = 0;
    let mut observations = BTreeMap::new();
    for n in [144, 200, 300, 400] {
        for order in 0..3 {
            let mut map = Map::new();
            for i in 0..n {
                let k = match order {
                    0 => i,
                    1 => n - 1 - i,
                    _ => i * 37 % n,
                };
                map.insert(Key(k + 1), [k as u8; 32]);
            }
            assert_eq!(depth(&map), 2);
            let initial = descriptor(&map);
            for cut in 0..=n {
                let mut a = map.clone();
                let b = a.split_off(&Key(cut + 1));
                let mut model = initial.clone();
                match model.split_known_shape(cut + 1) {
                    Some(out) => {
                        assert_eq!(model, descriptor(&a));
                        assert_eq!(out.kept, descriptor(&b));
                        assert_eq!(
                            out.btree_drain_steps,
                            if a.len() < 32 { 0 } else { a.len() as u64 }
                        );
                        accepted += 1;
                    }
                    None => {
                        assert_eq!(model, initial);
                        deferred += 1;
                        for side in [&a, &b] {
                            if side.len() >= 32 {
                                *observations.entry(side.len()).or_insert(0u8) |=
                                    1u8 << depth(side);
                            }
                        }
                    }
                }
            }
        }
    }
    let both: Vec<_> = observations
        .into_iter()
        .filter_map(|(k, v)| (v == 6).then_some(k))
        .collect();
    println!("accepted={accepted} deferred={deferred} observed_at_both_heights={both:?}");
    assert!(accepted > 0 && !both.is_empty());
}
