// Reuse the independent projection specialization, including its allocator.
#[allow(dead_code)]
#[path = "../RE-008-node115-latency-ema-projection/collector-hits/hits.rs"]
mod hits;

use node115_latency_ema_projection::{Tracker, Trackers};
use std::collections::BTreeSet;

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let call = std::hint::black_box(hits::project_rows as fn(&BTreeSet<_>, &Trackers) -> Vec<_>);
    for count in [0u8, 1, 4, 5, 8, 9] {
        let keys: BTreeSet<_> = (0..=count).map(|i| [i; 20]).collect();
        for invalid in [false, true] {
            let trackers = Trackers::Tree(
                (0..=count)
                    .map(|i| {
                        (
                            [i; 20],
                            Tracker {
                                prefix: [0; 16],
                                numerator: 1.,
                                denominator: if invalid && i == count { -1. } else { 1. },
                                tail: [0; 72],
                            },
                        )
                    })
                    .collect(),
            );
            let model = trackers.collect_keys(&keys);
            let probe = std::panic::catch_unwind(|| call(&keys, &trackers));
            assert_eq!(model.is_err(), invalid);
            assert_eq!(probe.is_err(), invalid);
            if !invalid {
                let rows = probe.unwrap();
                assert_eq!(rows, model.unwrap());
                assert_eq!(rows.len(), usize::from(count) + 1);
                println!("prior={count} valid_capacity={}", rows.capacity());
            } else {
                println!("prior={count} invalid=Err probe=unwind");
            }
        }
    }
    drop(std::panic::take_hook());
}
