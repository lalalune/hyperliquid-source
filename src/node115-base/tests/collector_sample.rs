use chrono::DateTime;
use node115_base::{
    latency_ema_projection::{Tracker, Trackers, line::*},
    time::collector_stamp,
    time_producer::Error,
};

struct Capture {
    stamp: Stamp,
    calls: Vec<&'static str>,
    frame: Vec<u8>,
}

impl Tokens for Capture {}

impl Effects<u8> for Capture {
    type Path = u8;
    fn now(&mut self) -> Stamp {
        self.calls.push("now");
        self.stamp
    }
    fn rotate(&mut self, _: Period, stamp: Stamp) -> Option<(Period, u8)> {
        self.calls.push("rotate");
        assert_eq!(stamp, self.stamp);
        Some((
            Period {
                date: stamp[0],
                hourly: 1,
                hour: (stamp[1] / 3600) as u8,
            },
            7,
        ))
    }
    fn open(&mut self, path: u8) -> Option<u8> {
        self.calls.push("open");
        Some(path)
    }
    fn write(&mut self, handle: &mut Option<u8>, stamp: Stamp, line: &[u8]) {
        self.calls.push("write");
        assert_eq!(*handle, Some(7));
        assert_eq!(stamp, self.stamp);
        self.frame.extend_from_slice(line);
    }
    fn flush_enabled(&mut self) -> bool {
        true
    }
    fn flush(&mut self, handle: &mut u8) {
        assert_eq!(*handle, 7);
        self.calls.push("flush");
    }
}

#[test]
fn one_sample_through_projection_rotation_and_write() {
    let max = chrono::NaiveDateTime::MAX.and_utc().timestamp();
    for count in [64u8, 65] {
        let tree = Trackers::Tree(
            (0..count)
                .map(|k| {
                    (
                        [k; 20],
                        Tracker {
                            prefix: [0; 16],
                            numerator: 3.,
                            denominator: 2.,
                            tail: [0; 72],
                        },
                    )
                })
                .collect(),
        );
        let keys = (0..=count).map(|k| [k; 20]).collect();
        let pairs = (0..count)
            .map(|k| format!("[\"0x{}\",1.5]", format!("{k:02x}").repeat(20)))
            .collect::<Vec<_>>()
            .join(",");
        for s in [
            0,
            3599,
            3600,
            86399,
            86400,
            951782400,
            4294967295,
            4294967296,
            253402300800,
            max,
        ] {
            for n in [0, 1, 1000, 1000000, 123456000, 999999999] {
                let stamp = collector_stamp(s, n).unwrap();
                let dt = DateTime::from_timestamp(s, n as u32).unwrap().naive_utc();
                let expected = format!("[\"{dt:?}\",[{pairs}]]\n");
                for enabled in [true, false] {
                    let mut io = Capture {
                        stamp,
                        calls: vec![],
                        frame: vec![],
                    };
                    let mut w = Writer {
                        handle: enabled.then_some(1),
                        period: Period {
                            date: 0,
                            hourly: 1,
                            hour: 0,
                        },
                        last: [0; 3],
                        flush: true,
                    };
                    let rows = tree.build_rows(&keys).unwrap();
                    assert_eq!(matches!(rows, Rows::Large(_)), count > 64);
                    assert_eq!(w.consume(rows, &mut io), stamp);
                    if enabled {
                        assert_eq!(io.calls, ["now", "rotate", "open", "write", "flush"]);
                        assert_eq!(io.frame, expected.as_bytes());
                        assert_eq!(w.last, stamp);
                        assert_eq!(w.period.date, stamp[0]);
                    } else {
                        assert_eq!(io.calls, ["now", "rotate"]);
                        assert!(io.frame.is_empty());
                        assert_eq!(w.last, [0; 3]);
                    }
                }
            }
        }
    }
}

#[test]
fn clock_failure_boundaries() {
    assert_eq!(collector_stamp(-1, 999999999), Err(Error::BeforeEpoch));
    assert_eq!(collector_stamp(-1, 1000000000), Err(Error::Nanoseconds));
    assert_eq!(collector_stamp(0, u64::MAX), Err(Error::Nanoseconds));
    let end = chrono::NaiveDateTime::MAX.and_utc().timestamp();
    for s in [end + 1, i64::MAX] {
        assert_eq!(collector_stamp(s, 0), Err(Error::DateRange));
    }
}
