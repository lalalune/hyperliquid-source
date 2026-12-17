//! The fixture supplies only the five compact ranges read by node #115.
use chrono::NaiveDateTime;
use node_runtime::{
    net_utils::rw_lock::ProfiledRwLock,
    stream_msg::{SlowAbciReader, VisorStateInput, VisorStatePublisher},
};
use std::{
    fs,
    io::{self, BufRead, Write},
    path::Path,
    time::Duration,
};

fn run(tracking: bool, home: &str) {
    let image = vec![0xa5_u8; 0x42c8];
    let runner = SlowAbciReader::new(if tracking {
        ProfiledRwLock::with_tracking("slow", image, Duration::from_secs(60))
    } else {
        ProfiledRwLock::new("slow", image)
    });
    let mut out = io::stdout().lock();
    for (i, row) in io::stdin().lock().lines().enumerate() {
        let input = row.unwrap();
        let mut fields = input.split_whitespace();
        let mut take = || fields.next().unwrap();
        {
            let mut image = runner.engine.write();
            let mut put = |at, n: usize| {
                let hex = take();
                assert_eq!(hex.len(), n * 2);
                for j in 0..n {
                    image[at + j] = u8::from_str_radix(&hex[j * 2..j * 2 + 2], 16).unwrap();
                }
            };
            put(0x10, 16);
            put(0x28, 8);
            put(0x10e8, 16);
            put(0x60, 12);
        }
        let mut date = || take().parse::<NaiveDateTime>().unwrap();
        let (wall, count_clock, stamp) = (date(), date(), date());
        assert!(fields.next().is_none());
        let root = format!("{home}/{i}");
        fs::create_dir(&root).unwrap();
        let mut ticks = [stamp, stamp, stamp, wall, count_clock, stamp, stamp].into_iter();
        let mut publisher = VisorStatePublisher::open(&root, || ticks.next().unwrap(), || i as u32);
        let time = publisher.publish_current(&runner, |image| {
            VisorStateInput::from_compact_image(image).unwrap()
        });
        drop(publisher);
        assert_eq!(time, stamp);
        assert!(ticks.next().is_none());
        assert_eq!(runner.engine.read_count(), i as u64 + 1);
        let (minute, count) = runner.read_count();
        out.write_all(&minute.to_le_bytes()).unwrap();
        out.write_all(&count.to_le_bytes()).unwrap();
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

fn main() {
    run(
        std::env::args().nth(2).as_deref() == Some("track"),
        &std::env::args().nth(1).unwrap(),
    );
}
