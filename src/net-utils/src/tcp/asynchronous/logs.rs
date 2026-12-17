//! #115 traffic and LZ4 reporting tasks, 0x4781880 and 0x4784e90.

use super::super::{LZ4_STATS_WINDOW_SECS, TRAFFIC_RECORDER_WINDOW_SECS, listener::sleep_seconds};
use super::{CompressionSample, Direction, Key, RegistryKey, sample_compression, traffic_report};
use node115_base::{daily_liner::DailyLiner, time::utc_now};
use serde::{Serialize, Serializer};
use std::sync::{LazyLock, OnceLock};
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

// The two report writers call the same endpoint serializer at 0x4781f10.
// The tuple follows hash order, with a direction name in place of the tag.
impl Serialize for RegistryKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;

        let (ip, port, direction) = &self.0;
        let mut fields = serializer.serialize_tuple(3)?;
        match direction {
            Direction::In => fields.serialize_element("In")?,
            Direction::Out => fields.serialize_element("Out")?,
        }
        fields.serialize_element(ip)?;
        fields.serialize_element(port)?;
        fields.end()
    }
}

fn traffic_rows(rows: Vec<(Key, f64)>) -> Vec<(RegistryKey, f64)> {
    rows.into_iter()
        .map(|(key, rate)| (RegistryKey(key), rate))
        .collect()
}

fn lz4_rows(rows: Vec<(Key, CompressionSample)>) -> Vec<(RegistryKey, u64, u64, f64)> {
    rows.into_iter()
        .map(|(key, s)| (RegistryKey(key), s.raw, s.blocks, s.ratio))
        .collect()
}

// At 0x476f4a0, 0x476f710 and 0x476f920 the clock writes into the
// return slot. Keep the entire tuple alive through publication and flush.
// The vector drops at 0x476f670 and 0x476faf0 follow both operations.
#[inline(never)]
fn write(writer: &mut DailyLiner, payload: impl Serialize) -> chrono::NaiveDateTime {
    let now = utc_now();
    let line = (now, payload);
    writer.write_text_line(&now, || serde_json::to_string(&line));
    now
}

// At 0x4780a1b and 0x4783434 the spawner receives a data pointer and
// vtable. The writer is captured once at +0, the delay begins at +0xb0.
type ReportTask = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

fn traffic_logger(mut writer: DailyLiner) -> ReportTask {
    Box::pin(async move {
        loop {
            // The first poll delays. Re-arm after the write, without catch-up ticks.
            sleep_seconds(TRAFFIC_RECORDER_WINDOW_SECS).await;
            write(&mut writer, traffic_rows(traffic_report()));
        }
    })
}

fn lz4_stats(mut writer: DailyLiner) -> ReportTask {
    Box::pin(async move {
        loop {
            sleep_seconds(LZ4_STATS_WINDOW_SECS).await;
            let (rows, total) = sample_compression();
            if !rows.is_empty() {
                write(&mut writer, lz4_rows(rows));
            }
            if let Some(s) = total {
                write(&mut writer, (s.raw, s.blocks, s.ratio));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;
    use std::net::Ipv4Addr;

    #[test]
    fn both_directions_keep_every_port_numeric_and_the_ip_in_network_order() {
        let ip = Ipv4Addr::new(0, 9, 100, 255);
        for (direction, label) in [(Direction::In, "In"), (Direction::Out, "Out")] {
            for port in 0..=u16::MAX {
                let key = RegistryKey((ip, port, direction));
                let expected = format!(r#"["{label}","0.9.100.255",{port}]"#);
                assert_eq!(serde_json::to_string(&key).unwrap(), expected);
            }
        }
    }

    #[test]
    fn timestamp_endpoint_order_and_float_spelling() {
        let now = NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_nano_opt(13, 5, 7, 123_456_789)
            .unwrap();
        let outgoing = (Ipv4Addr::new(10, 0, 255, 7), 8000, Direction::Out);
        let incoming = (Ipv4Addr::new(192, 168, 1, 20), 9, Direction::In);
        let rates = traffic_rows(vec![(outgoing, 0.25), (incoming, 1e22)]);
        assert_eq!(
            serde_json::to_string(&(now, rates)).unwrap(),
            r#"["2024-02-29T13:05:07.123456789",[[["Out","10.0.255.7",8000],0.25],[["In","192.168.1.20",9],1e+22]]]"#
        );
        let rows = lz4_rows(vec![(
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
            serde_json::to_string(&traffic_rows(vec![(incoming, f64::NAN)])).unwrap(),
            r#"[[["In","192.168.1.20",9],null]]"#
        );
        assert_eq!(
            serde_json::to_string(&(now, traffic_rows(Vec::new()))).unwrap(),
            r#"["2024-02-29T13:05:07.123456789",[]]"#
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn report_futures_release_the_writer_before_and_during_the_first_delay() {
        use std::{
            fs,
            mem::size_of_val,
            task::{Context, Waker},
        };

        let home =
            std::env::temp_dir().join(format!("net-utils-report-drop-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let open = |name| {
            DailyLiner::open(home.to_str().unwrap(), name, utc_now, || {
                panic!("writer registration leaked across cancellation")
            })
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            for poll in [false, true] {
                let traffic = traffic_logger(open("traffic"));
                let lz4 = lz4_stats(open("lz4"));
                assert_eq!([size_of_val(&traffic), size_of_val(&lz4)], [16, 16]);
                for mut task in [traffic, lz4] {
                    assert_eq!(size_of_val(&*task), 0x150);
                    assert_eq!(std::mem::align_of_val(&*task), 8);
                    if poll {
                        assert!(
                            task.as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()))
                                .is_pending()
                        );
                    }
                }
            }
        });
        // Re-opening the original names cannot require a random fallback.
        drop(open("traffic"));
        drop(open("lz4"));
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn row_storage_outlives_the_record_write() {
        use std::{cell::Cell, fs, path::Path};

        struct Rows<'a>(&'a Path, &'a Cell<u64>);

        impl Serialize for Rows<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                // Exceed the liner's 16 KiB buffer so the write is visible on drop.
                serializer.serialize_str(&"x".repeat(32 * 1024))
            }
        }

        impl Drop for Rows<'_> {
            fn drop(&mut self) {
                self.1.set(
                    fs::read_dir(self.0)
                        .unwrap()
                        .map(|entry| entry.unwrap().metadata().unwrap().len())
                        .sum(),
                );
            }
        }

        let home = std::env::temp_dir().join(format!("net-utils-rows-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let mut writer =
            DailyLiner::open(home.to_str().unwrap(), "rows", utc_now, || unreachable!());
        let dir = home.join("data/rows");
        let seen = Cell::new(0);
        let stamped = write(&mut writer, Rows(&dir, &seen));
        assert_eq!(writer.last_time(), stamped);
        drop(writer);
        let bytes = fs::read_dir(&dir)
            .unwrap()
            .flat_map(|entry| fs::read(entry.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        fs::remove_dir_all(home).unwrap();
        let expected = format!("[\"{stamped:?}\",\"{}\"]\n", "x".repeat(32 * 1024));
        assert_eq!(bytes, expected.as_bytes());
        assert_eq!(
            seen.get(),
            bytes.len() as u64,
            "row data released before the file write"
        );
    }

    #[test]
    fn text_frames_append_one_lf_at_the_initial_json_capacity() {
        use std::fs;

        let now = NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_opt(1, 2, 3)
            .unwrap();
        let home = std::env::temp_dir().join(format!("net-utils-frames-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let mut writer =
            DailyLiner::open(home.to_str().unwrap(), "frames", || now, || unreachable!());
        let mut expected = String::new();
        for size in [127, 128, 129] {
            // Two quotes, two UTF-8 bytes and an escaped newline.
            let padding = "x".repeat(size - 6);
            let text = format!("é\n{padding}");
            writer.write_text_line(&now, || {
                let encoded = serde_json::to_string(&text)?;
                assert_eq!(encoded.len(), size);
                assert_eq!(encoded.capacity() == size, size == 128);
                Ok::<_, serde_json::Error>(encoded)
            });
            expected.push_str(&format!("\"é\\n{padding}\"\n"));
        }
        drop(writer);
        let bytes = fs::read_dir(home.join("data/frames"))
            .unwrap()
            .flat_map(|entry| fs::read(entry.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        fs::remove_dir_all(home).unwrap();
        assert_eq!(bytes, expected.as_bytes());
    }

    #[test]
    fn failed_encode_publishes_its_timestamp_and_discards_the_partial_line() {
        use std::fs;

        struct Invalid;

        impl Serialize for Invalid {
            fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("invalid row"))
            }
        }

        let home = std::env::temp_dir().join(format!("net-utils-encode-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let mut writer =
            DailyLiner::open(home.to_str().unwrap(), "bad", utc_now, || unreachable!());
        let stamped = write(&mut writer, Invalid);
        assert_eq!(writer.last_time(), stamped);
        let next = write(&mut writer, 42);
        drop(writer);
        let bytes = fs::read_dir(home.join("data/bad"))
            .unwrap()
            .flat_map(|entry| fs::read(entry.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        fs::remove_dir_all(home).unwrap();
        assert_eq!(bytes, format!("[\"{next:?}\",42]\n").as_bytes());
    }
}
