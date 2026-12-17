use node115_base::{
    daily_liner::{CollectorError, DailyLiner},
    latency_ema_projection::{Slot, Tracker, Trackers},
    time_producer::Error,
};
use std::{collections::VecDeque, fs};

fn inputs(tree: bool, bad: f64) -> Trackers {
    let fields = [(1, 3., 2.), (3, f64::NAN, -0.), (5, 1., bad)];
    if tree {
        return Trackers::Tree(
            fields
                .into_iter()
                .map(|(k, numerator, denominator)| {
                    (
                        [k; 20],
                        Tracker {
                            prefix: [0; 16],
                            numerator,
                            denominator,
                            tail: [0; 72],
                        },
                    )
                })
                .collect(),
        );
    }
    let mut slots = VecDeque::with_capacity(4);
    for (k, numerator, denominator) in fields {
        let slot = Slot {
            key: [k; 20],
            opaque: [0; 20],
            numerator,
            denominator,
            tail: [0; 72],
        };
        if k == 1 {
            for _ in 0..2 {
                slots.push_back(slot.clone());
            }
        }
        slots.push_back(slot);
        if k == 1 {
            slots.drain(..2);
        }
    }
    assert!(!slots.as_slices().1.is_empty());
    Trackers::Ordinary(slots)
}

#[test]
fn filter_before_clock_and_publish_only_complete_batches() {
    let root = std::env::temp_dir().join(format!("collector-producer-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let start = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc();
    for tree in [true, false] {
        let name = if tree { "tree" } else { "wrapped" };
        let mut writer =
            DailyLiner::open(root.to_str().unwrap(), name, || start, || unreachable!());
        let dir = root.join("data").join(name);
        let keys = [[3; 20], [2; 20], [1; 20], [3; 20]].into();
        for bad in [-1., f64::NAN] {
            let trackers = inputs(tree, bad);
            for failing in [vec![[5; 20]], vec![[1; 20], [3; 20], [5; 20]]] {
                assert_eq!(
                    writer.collect_latency(&trackers, &failing.into_iter().collect(), || panic!(
                        "clock before assertion"
                    )),
                    Err(CollectorError::Denominator)
                );
            }
            assert_eq!(
                writer.collect_latency(&trackers, &keys, || (86400, 1_000_000_000)),
                Err(CollectorError::Clock(Error::Nanoseconds))
            );
            assert_eq!(writer.last_time(), start);
            assert!(!dir.join("19700102").exists());
        }
        let trackers = inputs(tree, -1.);
        writer
            .collect_latency(&trackers, &keys, || (86400, 1))
            .unwrap();
        assert_eq!(
            writer.last_time().and_utc().timestamp_nanos_opt(),
            Some(86400000000001)
        );
        for missing in [vec![], vec![[2; 20], [4; 20]]] {
            writer
                .collect_latency(&trackers, &missing.into_iter().collect(), || (86401, 0))
                .unwrap();
        }
        writer.flush();
        assert_eq!(
            fs::read_to_string(dir.join("19700102")).unwrap(),
            concat!(
                "[\"1970-01-02T00:00:00.000000001\",[[\"0x0101010101010101010101010101010101010101\",1.5],[\"0x0303030303030303030303030303030303030303\",0.0]]]\n",
                "[\"1970-01-02T00:00:01\",[]]\n",
                "[\"1970-01-02T00:00:01\",[]]\n"
            )
        );
    }
    fs::remove_dir_all(root).unwrap();
}
