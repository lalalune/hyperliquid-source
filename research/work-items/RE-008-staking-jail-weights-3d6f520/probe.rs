#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
mod base;
use base::L1Map;
use std::collections::{btree_map, vec_deque};
type Address = [u8; 20];
type Time = (std::num::NonZeroI32, u32, u32);
pub enum Rows<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for Rows<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next(),
            Self::Large(i) => i.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
#[unsafe(no_mangle)]
pub fn collect_votes(rows: Rows<Address, Time>, weights: &L1Map<Address, u64>) -> Vec<(Time, u64)> {
    rows.filter_map(|(k, time)| weights.get(&k).map(|w| (time, *w)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::num::NonZeroI32;

    fn key(x: u8) -> Address {
        let mut a = [0; 20];
        a[19] = x;
        a
    }
    fn time(x: u8) -> Time {
        (NonZeroI32::new(-1 - x as i32).unwrap(), u32::MAX, x as u32)
    }
    #[test]
    fn tree_and_wrapped_ring() {
        assert_eq!(size_of::<Rows<Address, Time>>(), 72);
        assert_eq!(size_of::<Option<(Address, Time)>>(), 32);
        assert_eq!(size_of::<(Time, u64)>(), 24);
        for small in [true, false] {
            let mut ring = VecDeque::with_capacity(12);
            ring.extend((0..12).map(|i| (key(i), time(i))));
            ring.drain(..7);
            ring.extend((12..19).map(|i| (key(i), time(i))));
            assert!(!ring.as_slices().1.is_empty());
            let rows = if small {
                Rows::Small(ring.into_iter())
            } else {
                Rows::Large(ring.into_iter().collect::<BTreeMap<_, _>>().into_iter())
            };
            let weights = L1Map::Large(
                (0..100)
                    .filter(|i| i % 2 == 0)
                    .map(|i| (key(i), if i == 8 { 0 } else { u64::MAX }))
                    .collect(),
            );
            let out = collect_votes(rows, &weights);
            assert_eq!(
                out,
                (8..=18)
                    .step_by(2)
                    .map(|i| (time(i), if i == 8 { 0 } else { u64::MAX }))
                    .collect::<Vec<_>>()
            );
        }
    }
    #[test]
    fn empty_miss_and_last_byte() {
        let m = L1Map::Small(VecDeque::from([(key(1), 0), (key(255), 1 << 63)]));
        for n in [0, 1, 2] {
            let a = VecDeque::from([(key(0), time(9)), (key(255), time(1))]);
            let out = collect_votes(
                Rows::Small(a.into_iter().take(n).collect::<VecDeque<_>>().into_iter()),
                &m,
            );
            assert_eq!(
                out,
                if n == 2 {
                    vec![(time(1), 1 << 63)]
                } else {
                    vec![]
                }
            );
        }
        assert!(collect_votes(Rows::Large(BTreeMap::new().into_iter()), &m).is_empty());
    }
}
