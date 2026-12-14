//! #115 traffic and LZ4 reporting tasks, 0x4781880 and 0x4784e90.

use super::{CompressionSample, Direction, Key, sample_compression, traffic_report};
use node115_base::{daily_liner::DailyLiner, time::utc_now};
use serde::{Serialize, Serializer};
use std::net::Ipv4Addr;
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;
use tokio::runtime::Handle;

struct Reports {
    home: String,
    runtime: Handle,
}

static REPORTS: OnceLock<Option<Reports>> = OnceLock::new();

/// Supply the node home and runtime before opening streams. Returns false if
/// a configuration was already installed or a stream was already opened.
/// The first registry access starts the corresponding writer under `home/data`.
/// Without a configuration, snapshots remain caller driven.
pub fn enable_reports(home: String, runtime: Handle) -> bool {
    REPORTS.set(Some(Reports { home, runtime })).is_ok()
}

// The task and map have distinct lazy guards. Whichever getter runs first
// selects the configuration for both tasks before taking the map mutex.
pub(super) static TRAFFIC_TASK: LazyLock<()> = LazyLock::new(|| {
    if let Some(config) = REPORTS.get_or_init(|| None) {
        let writer = DailyLiner::open(&config.home, "tcp_traffic", utc_now, rand::random)
            .into_hourly(&utc_now());
        drop(config.runtime.spawn(traffic_logger(writer)));
    }
});

pub(super) static LZ4_TASK: LazyLock<()> = LazyLock::new(|| {
    if let Some(config) = REPORTS.get_or_init(|| None) {
        let writer = DailyLiner::open(&config.home, "tcp_lz4_stats", utc_now, rand::random);
        drop(config.runtime.spawn(lz4_stats(writer)));
    }
});

fn endpoint((ip, port, direction): Key) -> (&'static str, Ipv4Addr, u16) {
    let name = match direction {
        Direction::In => "In",
        Direction::Out => "Out",
    };
    (name, ip, port)
}

struct TrafficRows(Vec<(Key, f64)>);

impl Serialize for TrafficRows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|&(key, rate)| (endpoint(key), rate)))
    }
}

struct Lz4Rows(Vec<(Key, CompressionSample)>);

impl Serialize for Lz4Rows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.0
                .iter()
                .map(|&(key, s)| (endpoint(key), s.raw, s.blocks, s.ratio)),
        )
    }
}

// Each write takes its own UTC sample. DailyLiner rotates the file first,
// discards a failed encode and appends the newline on a successful encode.
fn write(writer: &mut DailyLiner, payload: impl Serialize) {
    let now = utc_now();
    writer.write_line(&now, |buf| serde_json::to_writer(buf, &(now, payload)));
}

async fn traffic_logger(mut writer: DailyLiner) {
    loop {
        // The first poll delays. Re-arm after the write, without catch-up ticks.
        tokio::time::sleep(Duration::from_secs(30)).await;
        write(&mut writer, TrafficRows(traffic_report()));
    }
}

async fn lz4_stats(mut writer: DailyLiner) {
    loop {
        tokio::time::sleep(Duration::from_secs(300)).await;
        let (rows, total) = sample_compression();
        if !rows.is_empty() {
            write(&mut writer, Lz4Rows(rows));
        }
        if let Some(s) = total {
            write(&mut writer, (s.raw, s.blocks, s.ratio));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    #[test]
    fn timestamp_endpoint_order_and_float_spelling() {
        let now = NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_nano_opt(13, 5, 7, 123_456_789)
            .unwrap();
        let outgoing = (Ipv4Addr::new(10, 0, 255, 7), 8000, Direction::Out);
        let incoming = (Ipv4Addr::new(192, 168, 1, 20), 9, Direction::In);
        let rates = TrafficRows(vec![(outgoing, 0.25), (incoming, 1e22)]);
        assert_eq!(
            serde_json::to_string(&(now, rates)).unwrap(),
            r#"["2024-02-29T13:05:07.123456789",[[["Out","10.0.255.7",8000],0.25],[["In","192.168.1.20",9],1e+22]]]"#
        );
        let rows = Lz4Rows(vec![(
            outgoing,
            CompressionSample {
                raw: 12,
                blocks: u64::MAX,
                ratio: -0.0,
            },
        )]);
        assert_eq!(
            serde_json::to_string(&rows).unwrap(),
            r#"[[["Out","10.0.255.7",8000],12,18446744073709551615,-0.0]]"#
        );
        assert_eq!(
            serde_json::to_string(&TrafficRows(vec![(incoming, f64::NAN)])).unwrap(),
            r#"[[["In","192.168.1.20",9],null]]"#
        );
        assert_eq!(
            serde_json::to_string(&(now, TrafficRows(Vec::new()))).unwrap(),
            r#"["2024-02-29T13:05:07.123456789",[]]"#
        );
    }
}
