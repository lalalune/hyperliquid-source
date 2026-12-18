// SPDX-License-Identifier: MIT
fn main() {
    fn make<K: Ord, V>(xs: Vec<(K, V)>, tree: bool) -> L1Map<K, V> {
        if tree {
            L1Map::Large(xs.into_iter().collect())
        } else {
            L1Map::Small(xs.into())
        }
    }
    let mut cases = 0;
    let now = Time {
        date: -1,
        secs: 2,
        frac: 3,
    };
    let mut times = Vec::new();
    for date in [i32::MIN, -2, -1, 0, i32::MAX] {
        for secs in [0, 1, 2, 3, u32::MAX] {
            for frac in [0, 2, 3, 4, u32::MAX] {
                let t = Time { date, secs, frac };
                let expected = (date, secs, frac) <= (-1, 2, 3);
                assert_eq!(t.due(&now), expected);
                times.push((t, expected));
            }
        }
    }
    for tree in [false, true] {
        for signer in [None, Some(now), Some(Time { frac: 4, ..now })] {
            for unit in std::iter::once(None).chain(times.iter().copied().map(Some)) {
                let a = make(signer.into_iter().map(|v| ([0; 20], v)).collect(), tree);
                let b = make(unit.into_iter().map(|(t, _)| ((), t)).collect(), tree);
                let entry = Tracker(make(vec![((), Votes(a, b))], tree), 0);
                let empty = Tracker(make(Vec::new(), tree), 0);
                let rows = make(vec![([1; 20], entry), ([2; 20], empty)], tree);
                let ok = signer.is_none_or(|t| t.frac <= 3) && unit.is_none_or(|(_, ok)| ok);
                let mut expected = Vec::new();
                if ok {
                    expected.push([1; 20]);
                }
                expected.push([2; 20]);
                assert_eq!(expired(rows.iter(), now), expected);
                cases += 1;
            }
        }
    }
    let mut splits = 0;
    for shift in 1..8 {
        for bad in 0..=8 {
            let mut ring = VecDeque::with_capacity(8);
            ring.extend((0..8).map(|_| ((), now)));
            ring.rotate_left(shift);
            if bad < 8 {
                ring[bad].1.frac += 1;
            }
            assert!(!ring.as_slices().1.is_empty());
            let m = L1Map::Small(ring);
            let mut it = m.values();
            assert_eq!(it.all(move |t| t.due(&now)), bad == 8);
            assert_eq!(it.count(), 7usize.saturating_sub(bad));
            splits += 1;
        }
    }
    println!("{cases} expiry cases, {splits} wrapped iterator cases");
}
