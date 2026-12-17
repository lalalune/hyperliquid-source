//! Exercise the actual staged writes and hourly rotations in an isolated home.
use chrono::NaiveDateTime;
use node_runtime::stream_msg::{VisorAbciState, VisorStatePublisher};
use std::{
    fs,
    io::{self, BufRead, Write},
    path::Path,
    time::Instant,
};

fn main() {
    let home = std::env::args().nth(1).unwrap();
    let mut lines = io::stdin().lock().lines();
    let now = || {
        "2024-02-29T23:59:59.999999999"
            .parse::<NaiveDateTime>()
            .unwrap()
    };
    let mut state = VisorAbciState {
        hardfork_version: 1,
        initial_height: 2,
        height: 3,
        scheduled_freeze_height: None,
        consensus_time: now(),
        wall_clock_time: now(),
    };
    if std::env::args().nth(2).as_deref() == Some("cadence") {
        let mut publisher = VisorStatePublisher::open(&home, now, || 115);
        let mut calls = Vec::new();
        let started = Instant::now();
        std::panic::set_hook(Box::new(|_| {}));
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            publisher.run(|name| {
                assert_eq!(name, "get_visor_state");
                calls.push(started.elapsed());
                if calls.len() == 2 {
                    std::panic::panic_any(115u32)
                }
                state
            })
        }))
        .unwrap_err();
        assert_eq!(err.downcast_ref::<u32>(), Some(&115));
        assert_eq!(calls.len(), 2);
        assert!((calls[1] - calls[0]).as_secs() >= 5);
        println!(
            "first_us={} second_us={}",
            calls[0].as_micros(),
            calls[1].as_micros()
        );
        return;
    }
    let mut out = io::stdout().lock();
    for (i, row) in lines.by_ref().enumerate() {
        let input = row.unwrap();
        let mut fields = input.split_whitespace();
        let mut take = || fields.next().unwrap();
        state.hardfork_version = take().parse().unwrap();
        state.initial_height = take().parse().unwrap();
        state.height = take().parse().unwrap();
        state.scheduled_freeze_height = match take() {
            "-" => None,
            s => Some(s.parse().unwrap()),
        };
        state.consensus_time = take().parse().unwrap();
        state.wall_clock_time = take().parse().unwrap();
        let stamp = take().parse::<NaiveDateTime>().unwrap();
        assert!(fields.next().is_none());
        let root = format!("{home}/{i}");
        fs::create_dir(&root).unwrap();
        let mut ticks = [now(), now(), now(), state.wall_clock_time, stamp].into_iter();
        let mut publisher = VisorStatePublisher::open(&root, || ticks.next().unwrap(), || i as u32);
        assert_eq!(publisher.publish(&state), stamp);
        drop(publisher);
        assert!(ticks.next().is_none());
        let snapshot = "hyperliquid_data/visor_abci_state.json";
        let history = format!(
            "data/visor_abci_states/hourly/{}/{}",
            stamp.format("%Y%m%d"),
            stamp.format("%-H")
        );
        for suffix in [snapshot, &history] {
            let record = fs::read(Path::new(&root).join(suffix)).unwrap();
            out.write_all(&(record.len() as u32).to_le_bytes()).unwrap();
            out.write_all(&record).unwrap();
        }
    }
}
