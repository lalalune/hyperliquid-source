// Append after the recorder and imports of tree-sequence/outer.rs.
fn main() {
    for n in [1, 6, 11, 12, 18, 19, 88, 89, 90, 628] {
        let mut cuts = vec![
            0,
            1,
            5,
            6,
            7,
            11,
            12,
            13,
            48,
            49,
            55,
            56,
            342,
            343,
            n / 2,
            n - 1,
            n,
        ];
        cuts.retain(|&k| k <= n);
        cuts.sort_unstable();
        cuts.dedup();
        for &lo in &cuts {
            for &hi in cuts.iter().filter(|&&i| i >= lo) {
                let mut map = BTreeMap::new();
                for i in 0..n {
                    map.insert(
                        [i as u64; 4],
                        (
                            VecDeque::<[u64; 13]>::with_capacity(i + 1),
                            VecDeque::<[u64; 12]>::with_capacity(n - i),
                        ),
                    );
                }
                let mut iter = map.into_iter();
                for i in 0..lo {
                    assert_eq!(iter.next().unwrap().0, [i as u64; 4]);
                }
                for i in (hi..n).rev() {
                    assert_eq!(iter.next_back().unwrap().0, [i as u64; 4]);
                }
                assert_eq!(iter.len(), hi - lo);
                COUNT.store(0, Relaxed);
                ACTIVE.store(true, Relaxed);
                drop(std::hint::black_box(iter));
                ACTIVE.store(false, Relaxed);
                print!("{n} {lo} {hi}");
                for slot in &SIZES[..COUNT.load(Relaxed)] {
                    print!(" {}", slot.load(Relaxed));
                }
                println!();
            }
        }
    }
}
