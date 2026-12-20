//! Synthetic addresses, UTC samples and callbacks from the local net-utils driver.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::*;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::io::{self, Write};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::Path;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler")
}

const LABEL: &str = "Dropping tcp stream over concurrency limit";
const FIXED: &str = "2024-03-01T00:00:01.002003004";
const BUCKET: &str = "2024-02-29T23:59:00";

fn parse(s: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").unwrap()
}
fn sink(name: &str) -> Liner {
    assert!(!Path::new(name).exists());
    Liner::new(name.to_owned())
}

#[test]
fn native_layout() {
    assert_eq!(size_of::<Stamp>(), 12);
    assert_eq!(size_of::<Limit>(), 48);
    assert_eq!(size_of::<Excess>(), 32);
    assert_eq!(size_of::<IpAddr>(), 17);
    assert_eq!(size_of::<SocketAddr>(), 32);
    assert_eq!((offset_of!(Limit, 0), offset_of!(Limit, 1)), (0, 16));
    assert_eq!((offset_of!(Excess, 0), offset_of!(Excess, 1)), (0, 12));
    assert_eq!(offset_of!((Stamp, Limit), 1), 16);
    assert_eq!(offset_of!((Stamp, Excess), 1), 12);
    assert_eq!(LABEL.len(), 42);
}

#[test]
fn net_utils_callbacks() {
    let mut writer = sink("admission.jsonl");
    let time = parse(FIXED);
    let mut counts = [0, 0];
    for line in fs::read_to_string("callbacks.tsv").unwrap().lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["socket", label, addr] => {
                assert_eq!(*label, LABEL);
                limit_at(&mut writer, time, (LABEL, addr.parse().unwrap()));
                counts[0] += 1;
            }
            ["ip", start, addr] => {
                excess_at(
                    &mut writer,
                    time,
                    (Stamp(parse(start)), addr.parse().unwrap()),
                );
                counts[1] += 1;
            }
            _ => panic!("unexpected callback"),
        }
    }
    drop(writer);
    assert_eq!(counts, [13, 160]);
    let data = fs::read("admission.jsonl").unwrap();
    assert_eq!(data.len(), 12746);
    assert_eq!(data.iter().filter(|&&b| b == 10).count(), 173);
    println!("13 connection and 160 rate reports");
}

#[test]
fn address_and_port_boundaries() {
    let mut writer = sink("addresses.jsonl");
    let mut expected = String::new();
    let clock = parse(FIXED);
    let bucket = parse(BUCKET);
    for byte in 0..=u8::MAX {
        let v4 = Ipv4Addr::new(byte, 255 - byte, byte.wrapping_add(1), byte.rotate_left(1));
        let v6 = Ipv6Addr::from(std::array::from_fn::<_, 16, _>(|i| {
            byte.wrapping_add((i * 17) as u8)
        }));
        for ip in [
            IpAddr::V4(v4),
            IpAddr::V6(v4.to_ipv6_mapped()),
            IpAddr::V6(v6),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            excess_at(&mut writer, clock, (Stamp(bucket), ip));
            writeln!(expected, r#"["{FIXED}",["{BUCKET}","{ip}"]]"#).unwrap();
            for port in [0, 9, 10, 999, 1000, 9999, 10000, u16::MAX] {
                let peer = SocketAddr::new(ip, port);
                limit_at(&mut writer, clock, (LABEL, peer));
                writeln!(expected, r#"["{FIXED}",["{LABEL}","{peer}"]]"#).unwrap();
            }
        }
        let scoped = SocketAddr::V6(SocketAddrV6::new(v6, u16::MAX, u32::from(byte), u32::MAX));
        limit_at(&mut writer, clock, (LABEL, scoped));
        writeln!(
            expected,
            r#"["{FIXED}",["{LABEL}","[{v6}%4294967295]:65535"]]"#
        )
        .unwrap();
    }
    drop(writer);
    let data = fs::read("addresses.jsonl").unwrap();
    assert_eq!(data.len(), expected.len());
    assert_eq!(
        data.iter().zip(expected.bytes()).position(|(&a, b)| a != b),
        None
    );
    let rows = data.iter().filter(|&&b| b == 10).count();
    assert_eq!(rows, 9472);
    println!("{rows} independent rows {} bytes", data.len());
}

#[test]
fn active_and_inactive_clock() {
    let start = parse(BUCKET);
    let mut writer = Writer {
        prefix: "dated".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: start,
        hour: None,
        flushed: false,
    };
    let peer: SocketAddr = "[2001:db8::5%4294967295]:65535".parse().unwrap();
    let item = (LABEL, peer);
    limit(&mut writer, item);
    excess(&mut writer, (Stamp(start), peer.ip()));
    assert_eq!(writer.last, start);
    assert!(!Path::new("dated").exists());
    writer.liner = Some(sink("before"));
    let mut files = BTreeMap::<_, String>::new();
    let a = limit(&mut writer, item).naive_utc();
    assert_eq!(writer.last, a);
    writeln!(
        files.entry(a.date()).or_default(),
        r#"["{a:?}",["{LABEL}","{peer}"]]"#
    )
    .unwrap();
    let b = excess(&mut writer, (Stamp(start), peer.ip())).naive_utc();
    assert_eq!(writer.last, b);
    writeln!(
        files.entry(b.date()).or_default(),
        r#"["{b:?}",["{BUCKET}","2001:db8::5"]]"#
    )
    .unwrap();
    drop(writer);
    for (date, data) in files {
        assert_eq!(
            fs::read(format!("dated/{date:?}")).unwrap(),
            data.as_bytes()
        );
    }
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

struct Short(Vec<u8>, usize);
impl Write for Short {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = (self.1 - self.0.len()).min(bytes.len());
        if n == 0 && !bytes.is_empty() {
            return Err(io::Error::other("full"));
        }
        self.0.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn cut<T: serde::Serialize>(body: T, want: &str) -> usize {
    for i in 0..=want.len() {
        let mut out = Short(buffer(i), i);
        let res = serde_json::to_writer(&mut out, &body);
        assert_eq!(out.0, &want.as_bytes()[..i]);
        if i == want.len() {
            res.unwrap();
        } else {
            assert!(res.unwrap_err().is_io());
        }
    }
    want.len() + 1
}

#[test]
fn escapes_and_every_short_sink() {
    let mut total = 0;
    for addr in [
        "0.0.0.0:0",
        "[::1]:1",
        "[::ffff:192.0.2.3]:9",
        "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535",
    ] {
        let peer: SocketAddr = addr.parse().unwrap();
        let socket = (Stamp(parse(FIXED)), ("x\"\\\n\t\0λ", peer));
        total += cut(
            socket,
            &format!(r#"["{FIXED}",["x\"\\\n\t\u0000λ","{addr}"]]"#),
        );
        let ip = peer.ip();
        total += cut(
            (Stamp(parse(FIXED)), (Stamp(parse(BUCKET)), ip)),
            &format!(r#"["{FIXED}",["{BUCKET}","{ip}"]]"#),
        );
    }
    println!("{total} compact output limits");
}
