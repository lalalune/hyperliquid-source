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
        let cap = n as usize + 2;
        let head = cap - 1;
        let mut slots = vec![[255; 24]; cap];
        let mut originals = BTreeMap::new();
        let mut tracker = TrackerProjection::default();
        let mut history = BTreeMap::new();
        for h in (0..n).rev() {
            let Clock(a, b, c) = clock();
            let mut raw = [0; 24];
            raw[..8].copy_from_slice(&h.to_le_bytes());
            raw[8..12].copy_from_slice(&a.to_le_bytes());
            raw[12..16].copy_from_slice(&b.to_le_bytes());
            raw[16..20].copy_from_slice(&c.to_le_bytes());
            raw[20..].copy_from_slice(&(!(h as u32)).to_le_bytes());
            slots[(head + (n - 1 - h) as usize) % cap] = raw;
            originals.insert(h, raw);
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
        let mut pending = timer::PendingRing {
            slots: &mut slots,
            head,
            len: n as usize,
        };
        let result = tracker
            .replay_pending_ring(&mut pending, now, delay, &registry, 9, &history)
            .unwrap();
        assert!(tracker.ready.is_empty());
        assert_eq!(pending.head, head);
        print!("l{} ", pending.len);
        for i in 0..cap {
            let raw = slots[(head + i) % cap];
            if i >= n as usize {
                assert_eq!(raw, [255; 24]);
                continue;
            }
            let h = u64::from_le_bytes(raw[..8].try_into().unwrap());
            assert_eq!(raw, originals[&h]);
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
