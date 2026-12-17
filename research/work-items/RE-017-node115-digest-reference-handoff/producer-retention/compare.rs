use handoff::{timer::*, *};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let mut producer = PendingProducer {
            pending: PendingStorage::Ring {
                slots: vec![],
                head: 0,
                len: 0,
            },
            watermark: it.next().unwrap(),
            match_word: 0x55aa,
        };
        let state_key = it.next().unwrap();
        let n = it.next().unwrap();
        let mut tracker = TrackerProjection::default();
        for h in it.by_ref().take(n as usize) {
            let d = [h as u8; 32];
            tracker.heights.insert(
                h,
                HeightEntry {
                    selected: Some(d),
                    candidates: [(d, [[1; 32]].into())].into(),
                },
            );
        }
        let mut rows = Vec::new();
        while let Some(h) = it.next() {
            let mut row = [0xff; 104];
            row[..8].copy_from_slice(&h.to_le_bytes());
            row[8..16].copy_from_slice(&it.next().unwrap().to_le_bytes());
            rows.push(row);
        }
        let now = Clock(20, 8, 3);
        let used = producer
            .apply_rows(&mut tracker, state_key, now, &rows)
            .unwrap();
        print!("{used} {} {}", producer.watermark, producer.match_word);
        for key in tracker.heights.keys() {
            print!(" h{key}");
        }
        let PendingStorage::Ring { slots, head, len } = &producer.pending else {
            panic!()
        };
        for i in 0..*len {
            let slot = &slots[(head + i) % slots.len()];
            print!(" p{}", u64::from_le_bytes(slot[..8].try_into().unwrap()));
        }
        let replay = tracker
            .replay_pending(
                &mut producer.pending,
                now,
                0.,
                &[(1, [([1; 32], [2; 20])].into())].into(),
                1,
                &Default::default(),
            )
            .unwrap();
        for (h, d) in replay.sink_pairs {
            assert_eq!(d, [h as u8; 32]);
            print!(" s{h}");
        }
        for obs in replay.comparisons {
            assert_eq!(obs.comparison, Comparison::MissingLocal);
            print!(" c{}", obs.height);
        }
        println!();
    }
}
