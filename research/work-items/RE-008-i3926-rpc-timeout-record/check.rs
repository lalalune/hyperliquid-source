//! Exercise the typed callers, the file sink and fallible encoding with synthetic peers only.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::*;
use serde::{Serialize, Serializer};
use std::{
    fs,
    hint::black_box,
    io::{self, Read, Write},
    mem::{offset_of, size_of},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::Path,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {}

const LABEL: &str = "Rpc connection timed out";

fn instant(i: u8) -> NaiveDateTime {
    let (y, m, d, h, min, sec, ns) = match i {
        0 => (2024, 2, 29, 7, 8, 9, 10_203_000),
        1 => (1970, 1, 1, 0, 0, 0, 0),
        2 => (2016, 12, 31, 23, 59, 59, 1_999_999_999),
        3 => (2000, 1, 1, 12, 0, 0, 1_000_000),
        4 => (10000, 1, 1, 0, 0, 0, 1),
        _ => panic!("unrecognized timestamp"),
    };
    NaiveDate::from_ymd_opt(y, m, d)
        .unwrap()
        .and_hms_nano_opt(h, min, sec, ns)
        .unwrap()
}

fn sink(name: &str) -> Liner {
    assert!(!Path::new(name).exists());
    Liner::new(name.into())
}

fn take<const N: usize>(src: &mut &[u8]) -> [u8; N] {
    let mut bytes = [0; N];
    src.read_exact(&mut bytes).unwrap();
    bytes
}

fn cases() -> Vec<(NaiveDateTime, Expiry)> {
    let data = fs::read("input.bin").unwrap();
    let mut src = data.as_slice();
    let mut values = Vec::new();
    while !src.is_empty() {
        let [stamp, family] = take(&mut src);
        let port = u16::from_le_bytes(take(&mut src));
        let flow = u32::from_le_bytes(take(&mut src));
        let scope = u32::from_le_bytes(take(&mut src));
        let addr = take::<16>(&mut src);
        let socket = match family {
            4 => {
                let ip: [u8; 4] = addr[..4].try_into().unwrap();
                SocketAddr::from((Ipv4Addr::from(ip), port))
            }
            6 => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(addr), port, flow, scope)),
            _ => panic!("unrecognized address family"),
        };
        let n = u32::from_le_bytes(take(&mut src)) as usize;
        let message = String::from_utf8(src[..n].to_vec()).unwrap();
        src = &src[n..];
        values.push((instant(stamp), (LABEL, socket, message)));
    }
    assert_eq!(values.len(), 789);
    values
}

#[test]
fn physical_layout_and_borrows() {
    assert_eq!(size_of::<Expiry>(), 72);
    assert_eq!(size_of::<SocketAddr>(), 32);
    assert_eq!(
        (
            offset_of!(Expiry, 1),
            offset_of!(Expiry, 0),
            offset_of!(Expiry, 2)
        ),
        (0, 32, 48)
    );
    assert_eq!(offset_of!((Stamp, &Expiry), 1), 16);
    assert_eq!(size_of::<Writer>(), 176);
    assert_eq!(size_of::<Liner>(), 80);
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

#[test]
fn records_and_growth() {
    let mut out = sink("complete.jsonl");
    let mut full = 0;
    let mut spare = 0;
    let mut one = 0;
    for (when, record) in cases() {
        let original = record.clone();
        let ptr = record.2.as_ptr();
        let buf = serde_json::to_vec(&(Stamp(when), &record)).unwrap();
        match buf.capacity() - buf.len() {
            0 => full += 1,
            1 => one += 1,
            _ => spare += 1,
        }
        expiry_at(&mut out, when, &record);
        assert_eq!(record, original);
        assert_eq!(ptr, record.2.as_ptr());
    }
    drop(out);
    assert!(full > 0 && one > 0 && spare > 0);
    let data = fs::read("complete.jsonl").unwrap();
    assert_eq!(data.iter().filter(|&&x| x == b'\n').count(), 789);
    assert_eq!(data.last(), Some(&b'\n'));
    assert_eq!(data, fs::read("expected.bin").unwrap());
    println!("spare bytes before newline 0={full} 1={one} more={spare}");
}

struct Limited {
    buffer: Vec<u8>,
    left: usize,
}

impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.left == 0 && !bytes.is_empty() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = bytes.len().min(self.left).min(7);
        self.buffer.extend_from_slice(&bytes[..n]);
        self.left -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn short_writes_and_lf() {
    let rows = cases();
    let data = fs::read("expected.bin").unwrap();
    let expected: Vec<_> = data.split_inclusive(|x| *x == b'\n').collect();
    assert_eq!(expected.len(), rows.len());
    let mut count = 0;
    for i in [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 765, 766, 767, 768, 772, 773, 774, 775,
        776,
    ] {
        let (now, value) = &rows[i];
        let line = expected[i];
        for limit in 0..=line.len() + 1 {
            let mut w = Limited {
                buffer: vec![],
                left: limit,
            };
            let json = serde_json::to_writer(&mut w, &(Stamp(*now), value));
            assert_eq!(json.is_ok(), limit >= line.len() - 1);
            if let Err(err) = &json {
                assert!(err.is_io());
            } else {
                assert_eq!(w.write_all(b"\n").is_ok(), limit >= line.len());
            }
            assert_eq!(w.buffer, &line[..limit.min(line.len())]);
            count += 1;
        }
    }
    println!("short write limits including successes {count}");
}

#[test]
fn failed_serialization_writes_nothing() {
    struct Reject;
    impl Serialize for Reject {
        fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("rejected test value"))
        }
    }
    let mut out = sink("reject");
    base::records::put(&mut out, &instant(1), &(LABEL, Reject));
    assert!(!Path::new("reject").exists());
    expiry_at(
        &mut out,
        instant(1),
        &(LABEL, "192.0.2.5:0".parse().unwrap(), "ok".into()),
    );
    drop(out);
    let text = fs::read_to_string("reject").unwrap();
    assert_eq!(
        text,
        "[\"1970-01-01T00:00:00\",[\"Rpc connection timed out\",\"192.0.2.5:0\",\"ok\"]]\n"
    );
}

#[test]
fn wall_clock_and_rotation() {
    let value = (
        LABEL,
        "[2001:db8::1]:65535".parse().unwrap(),
        "expired".to_owned(),
    );
    let mut w = Writer {
        prefix: "days".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: instant(1),
        hour: None,
        flushed: false,
    };
    expiry(&mut w, &value);
    assert_eq!(w.last, instant(1));
    assert!(!Path::new("days").exists());
    w.liner = Some(sink("old"));
    let now = expiry(&mut w, &value);
    assert_eq!(w.last, now);
    assert_eq!(w.date, now.date());
    drop(w);
    let line = fs::read_to_string(format!("days/{:?}", now.date())).unwrap();
    assert_eq!(
        line,
        format!("[\"{now:?}\",[\"{LABEL}\",\"[2001:db8::1]:65535\",\"expired\"]]\n")
    );
}
