use settlement::{settle_compact, Fault, Position, Timestamp};
use std::collections::{BTreeMap, VecDeque};

fn main() {
    for head in 0..5 {
        for timed in [false, true] {
            for (fault, (offset, size)) in [(4, 0), (4, 1), (2, -1), (3, 2)].into_iter().enumerate()
            {
                for index in 0..5 {
                    let mut rates = BTreeMap::new();
                    let mut ring = VecDeque::with_capacity(5);
                    for i in 0..5i64 {
                        let key = 10000 * (i + 1) as u64
                            + if i == index { offset } else { (i % 2) as u64 };
                        rates.insert(key, 0.5);
                        ring.push_back((
                            key,
                            Position {
                                margin_mode: (i % 2) as u8,
                                isolated_balance: 50 + i,
                                size: if i == index {
                                    size
                                } else if i % 2 == 0 {
                                    2
                                } else {
                                    -1
                                },
                                funding_accumulators: [i, -i, 10 + i],
                            },
                        ));
                    }
                    ring.make_contiguous().rotate_right(head);
                    ring.rotate_left(head);
                    assert_eq!(ring.as_slices().1.len(), head);
                    let before = ring.clone();
                    let mut cross = 100;
                    let time = timed.then_some(Timestamp {
                        date_word: 0xfd0016.try_into().unwrap(),
                        seconds: 59,
                        nanos: 501,
                    });
                    let err = settle_compact(
                        &mut ring,
                        &rates,
                        &[20, 30, 1 << 63, i64::MAX as u64],
                        &mut cross,
                        [1; 20],
                        time,
                    )
                    .unwrap_err();
                    let (kind, key) = match err {
                        Fault::OracleIndex { asset } => (0, asset),
                        Fault::NotionalRange { asset } => (1, asset),
                    };
                    let start = if timed { index as usize } else { 0 };
                    assert!(ring.iter().skip(start).eq(before.iter().skip(start)));
                    print!(
                        "{head} {} {fault} {index} {kind} {key} {}",
                        u8::from(timed),
                        cross as u64
                    );
                    for (k, p) in ring {
                        print!(
                            " {k} {} {} {}",
                            p.margin_mode, p.isolated_balance as u64, p.size as u64
                        );
                        for a in p.funding_accumulators {
                            print!(" {}", a as u64);
                        }
                    }
                    println!();
                }
            }
        }
    }
}
