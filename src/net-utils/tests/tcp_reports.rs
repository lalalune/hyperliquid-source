//! Process-isolated first-use test for the two #115 TCP report streams.
#![cfg(feature = "tcp-reports")]

use net_utils::Direction::Out;
use net_utils::tcp::asynchronous::{Stream, enable_reports};
use serde_json::{Value, json};
use std::{fs, net::Ipv4Addr, path::Path, time::Duration};

fn read_lines(dir: &Path) -> Vec<Value> {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    let mut records = Vec::new();
    for path in paths {
        if path.is_dir() {
            records.extend(read_lines(&path));
        } else {
            let text = fs::read_to_string(&path).unwrap();
            assert!(text.is_empty() || text.ends_with('\n'));
            for line in text.lines() {
                let record: Value = serde_json::from_str(line).unwrap();
                assert_eq!(record.as_array().unwrap().len(), 2);
                let timestamp = record[0].as_str().unwrap();
                assert!(timestamp.contains('T'));
                timestamp.parse::<chrono::NaiveDateTime>().unwrap();
                records.push(record);
            }
        }
    }
    records
}

async fn advance(seconds: u64) {
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

#[test]
fn lazy_hourly_traffic_and_daily_compression_use_separate_delays() {
    let home = std::env::temp_dir().join(format!("net-utils-reports-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let traffic = home.join("data/tcp_traffic/hourly");
    let compression = home.join("data/tcp_lz4_stats");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let install = || enable_reports(home.to_str().unwrap().to_owned(), runtime.handle().clone());
    assert!(install());
    assert!(!install());
    assert!(!home.join("data").exists());
    let encoded = runtime.block_on(async {
        let ip = Ipv4Addr::new(192, 0, 2, 20);
        let mut stream = Stream::new(Vec::new(), ip, 4002);
        let second = Stream::new((), ip, 4002);
        assert!(traffic.is_dir() && compression.is_dir());
        assert!(!compression.join("hourly").exists());
        stream.write_frame(&[0x41; 1025], None).await.unwrap();
        let totals = second.totals(Out);
        assert_eq!((totals.blocks, totals.raw), (1, 1025));
        tokio::task::yield_now().await;
        advance(29).await;
        assert!(read_lines(&traffic).is_empty());
        advance(1).await;
        let first = read_lines(&traffic);
        assert_eq!(first.len(), 1);
        let rows = first[0][1].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0], json!(["Out", "192.0.2.20", 4002]));
        assert!(rows[0][1].as_f64().unwrap() > 0.0);
        assert_eq!(rows[1], json!([["In", "192.0.2.20", 4002], 0.0]));
        // One late poll produces one snapshot and starts a fresh delay.
        advance(269).await;
        assert!(read_lines(&compression).is_empty());
        assert_eq!(second.totals(Out).raw, 1025);
        advance(1).await;
        assert_eq!(second.totals(Out).raw, 0);
        advance(300).await;
        totals.encoded
    });
    // Cancellation drops and flushes both writers, including the second LZ4 line.
    drop(runtime);
    let traffic_lines = read_lines(&traffic);
    let stats = read_lines(&compression);
    assert_eq!(traffic_lines.len(), 3);
    assert_eq!(stats.len(), 2);
    let ratio = encoded as f64 / 1025.0;
    assert_eq!(
        stats[0][1],
        json!([[["Out", "192.0.2.20", 4002], 1025, 1, ratio]])
    );
    assert_eq!(stats[1][1], json!([1025, 1, ratio]));
    assert_eq!(fs::read_dir(home.join("data")).unwrap().count(), 2);
    println!(
        "traffic records {}. compression records {stats}",
        traffic_lines.len(),
        stats = Value::Array(stats)
    );
    fs::remove_dir_all(home).unwrap();
}
