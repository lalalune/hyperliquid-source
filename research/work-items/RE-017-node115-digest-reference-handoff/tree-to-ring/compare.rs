use handoff::{timer::*, *};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut tree = std::collections::BTreeMap::new();
        let mut tracker = TrackerProjection::default();
        let mut history = std::collections::BTreeMap::new();
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        while let Some(h) = words.next() {
            tree.insert(
                h,
                Clock(
                    words.next().unwrap() as i32,
                    words.next().unwrap() as u32,
                    words.next().unwrap() as u32,
                ),
            );
            let digest = [h as u8; 32];
            tracker.heights.insert(
                h,
                HeightEntry {
                    selected: Some(digest),
                    candidates: [(digest, [[1; 32]].into())].into(),
                },
            );
            history.insert(h, digest);
        }
        let mut state = PendingStorage::Tree(tree);
        let registry = [(1, [([1; 32], [3; 20])].into())].into();
        for now in [Clock(20, 100, 0), Clock(20, 200, 0)] {
            let result = tracker
                .replay_pending(&mut state, now, 0., &registry, 1, &history)
                .unwrap();
            assert_eq!(result.sink_pairs.len(), result.comparisons.len());
            for ((h, d), obs) in result.sink_pairs.iter().zip(result.comparisons) {
                assert_eq!(*d, [*h as u8; 32]);
                assert_eq!(obs.height, *h);
                assert_eq!(obs.comparison, Comparison::Equal);
                print!("s{h} ");
            }
            match &state {
                PendingStorage::Tree(t) => print!("t{} ", t.len()),
                PendingStorage::Ring { slots, head, len } => {
                    print!("r{}-{head}-{len} ", slots.len());
                    for slot in slots.iter().take(*len) {
                        for b in &slot[..20] {
                            print!("{b:02x}");
                        }
                        print!(" ");
                    }
                }
            }
        }
        println!("end");
    }
}
