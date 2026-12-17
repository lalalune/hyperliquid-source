mod collect;
use collect::{keys, Members};
use std::collections::{BTreeMap, VecDeque};

#[test]
fn both_representations() {
    let mut count = 0;
    for n in (0..=68).chain([127, 128, 129, 255, 256, 257, 1024]) {
        for shift in 0..=n {
            let mut ring = VecDeque::with_capacity(n);
            for i in 0..n {
                let mut key = [0; 32];
                key[0] = (i % 31) as u8;
                key[31] = (i % 7) as u8;
                ring.push_back((key, ()));
            }
            for _ in 0..shift {
                let row = ring.pop_front().unwrap();
                ring.push_back(row);
            }
            let tree: BTreeMap<_, _> = ring.iter().copied().collect();
            let mut expected: Vec<_> = ring.iter().map(|r| r.0).collect();
            expected.sort_unstable();
            expected.dedup();
            for m in [Members::Tree(tree.iter()), Members::Flat(ring.iter())] {
                assert_eq!(keys(&m).into_iter().collect::<Vec<_>>(), expected);
                assert_eq!(m.clone().count(), m.size_hint().0);
                count += 1;
            }
        }
    }
    println!("{count} cases");
}
