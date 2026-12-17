use handoff::{timer::Clock, *};
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|n| n.parse::<u64>().unwrap());
        let n = words.next().unwrap();
        let delay = f64::from_bits(words.next().unwrap());
        let mut clock = || {
            Clock(
                words.next().unwrap() as i32,
                words.next().unwrap() as u32,
                words.next().unwrap() as u32,
            )
        };
        let now = clock();
        let mut pending = BTreeMap::new();
        let mut tracker = TrackerProjection::default();
        let mut history = BTreeMap::new();
        for h in (0..n).rev() {
            pending.insert(h, clock());
            let digest = [h as u8; 32];
            if h % 7 != 0 {
                let member = if h % 5 == 0 { 2 } else { 1 };
                tracker.heights.insert(
                    h,
                    HeightEntry {
                        selected: Some(digest),
                        candidates: [(digest, [[member; 32]].into())].into(),
                    },
                );
            }
            if h % 3 != 0 {
                let mut local = digest;
                if h % 11 == 0 {
                    local[31] ^= 1;
                }
                history.insert(h, local);
            }
        }
        let registry = [(9, [([1; 32], [3; 20])].into())].into();
        tracker.extract_selected(3, &registry, 9);
        let result = tracker
            .replay_pending_tree(&mut pending, now, delay, &registry, 9, &history)
            .unwrap();
        assert!(tracker.ready.is_empty());
        for h in pending.keys() {
            print!("p{h} ");
        }
        for (h, d) in result.sink_pairs {
            assert_eq!(d, [h as u8; 32]);
            print!("s{h} ");
        }
        for row in result.comparisons {
            print!("c{}{:?} ", row.height, row.comparison);
        }
        println!("end");
    }
}
