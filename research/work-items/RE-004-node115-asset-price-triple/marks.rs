//! Collect three independent lookups. Price is an opaque 16-byte payload.

use std::collections::{BTreeMap, VecDeque};
type Price = [u32; 4];
pub enum Map {
    Small(VecDeque<(u64, Price)>),
    Large(BTreeMap<u64, Price>),
}
impl Map {
    fn get(&self, key: &u64) -> Option<&Price> {
        match self {
            Self::Small(d) => d
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| d.get(i))
                .map(|(_, p)| p),
            Self::Large(b) => b.get(key),
        }
    }
}
pub struct View<'a> {
    first: &'a Map,
    asset: &'a u64,
    second: &'a Map,
    third: &'a Map,
}
#[inline(never)]
pub fn prices(v: View<'_>) -> [Option<Price>; 3] {
    [
        v.first.get(v.asset).copied(),
        v.second.get(v.asset).copied(),
        v.third.get(v.asset).copied(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn view_and_result_layout() {
        assert_eq!(
            [
                offset_of!(View, first),
                offset_of!(View, asset),
                offset_of!(View, second),
                offset_of!(View, third)
            ],
            [0, 8, 16, 24]
        );
        assert_eq!(size_of::<Map>(), 32);
        assert_eq!(size_of::<(u64, Price)>(), 24);
        assert_eq!(size_of::<Option<Price>>(), 20);
        assert_eq!(size_of::<[Option<Price>; 3]>(), 60);
    }

    #[test]
    fn wrapped_deque_and_multilevel_tree() {
        let mut d = VecDeque::with_capacity(8);
        for i in 0..8 {
            d.push_back((i, [i as u32; 4]));
        }
        for _ in 0..5 {
            d.pop_front();
        }
        for i in [8, 10, u64::MAX] {
            d.push_back((i, [i as u32; 4]));
        }
        assert!(!d.as_slices().1.is_empty());
        let ring = Map::Small(d);
        let tree = Map::Large((0..500).map(|k| (k, [k as u32, 2, 3, 4])).collect());
        let last = Map::Large(BTreeMap::from([(u64::MAX, [17; 4])]));
        for asset in [0, 4, 5, 7, 8, 9, 10, 11, 499, 500, u64::MAX] {
            let a = [5, 6, 7, 8, 10, u64::MAX]
                .contains(&asset)
                .then_some([asset as u32; 4]);
            let b = (asset < 500).then_some([asset as u32, 2, 3, 4]);
            let c = (asset == u64::MAX).then_some([17; 4]);
            for (first, second, third, want) in [
                (&ring, &tree, &last, [a, b, c]),
                (&tree, &last, &ring, [b, c, a]),
                (&last, &ring, &tree, [c, a, b]),
            ] {
                assert_eq!(
                    prices(View {
                        first,
                        asset: &asset,
                        second,
                        third
                    }),
                    want
                );
            }
        }
    }

    #[test]
    fn empty_maps() {
        let first = Map::Large(BTreeMap::new());
        let second = Map::Small(VecDeque::new());
        assert_eq!(
            prices(View {
                first: &first,
                asset: &0,
                second: &second,
                third: &first
            }),
            [None; 3]
        );
    }
}
