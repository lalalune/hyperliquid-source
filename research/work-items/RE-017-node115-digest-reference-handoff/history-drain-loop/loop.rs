fn main() {
    for n in [1usize, 6, 7, 11, 12, 18, 19, 31, 32, 88, 89, 90, 630] {
        for cut in [0, 1, 6, 7, n / 2, n - 1, n]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
        {
            if cut > n {
                continue;
            }
            let mut map = BTreeMap::new();
            for i in 0..n {
                let bucket = if i % 5 < 2 {
                    Bucket::Flat(VecDeque::with_capacity(i % 5 * 3))
                } else {
                    let mut tree = BTreeMap::new();
                    let len = [0, 0, 0, 1, 12][i % 5];
                    for j in 0..len {
                        let pair = Nested(
                            Map::Flat(VecDeque::with_capacity(j + 1)),
                            Map::Flat(VecDeque::with_capacity(len - j)),
                        );
                        tree.insert([j as u64; 4], pair);
                    }
                    Bucket::Tree(tree)
                };
                map.insert(i as u64, History(bucket, [0; 5]));
            }
            let mut iter = std::hint::black_box(map.into_iter());
            for _ in 0..cut {
                drop(iter.next().unwrap());
            }
            COUNT.store(0, Relaxed);
            ACTIVE.store(true, Relaxed);
            drop(iter);
            ACTIVE.store(false, Relaxed);
            print!("{n} {cut}");
            for slot in &SIZES[..COUNT.load(Relaxed)] {
                print!(" {}", slot.load(Relaxed));
            }
            println!();
        }
    }
}
