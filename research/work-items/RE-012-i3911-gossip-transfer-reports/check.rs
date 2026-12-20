//! All strings, IP addresses and measurements are local test inputs.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::*;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    hint::black_box,
    io::{self, Write},
    mem::{offset_of, size_of},
    net::Ipv4Addr,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler path")
}

const QUORUM: &str = "closing gossip stream because no quorum yet";
const REJECT: &str = "rejecting gossip stream because ";
const STATE: &str = "successfully sent abci_state";
const KVS: &str = "successfully sent evm kvs";
const HELLO: &str = "got tcp greeting";
const STATE_ERROR: &str = "could not send abci_state";
const KVS_ERROR: &str = "could not send evm kvs";
const AT: &str = "2024-02-29T23:59:59.012345678";
const MEASURES: &[(f64, &str)] = &[
    (0.0, "0.0"),
    (-0.0, "-0.0"),
    (1.25, "1.25"),
    (-2.5, "-2.5"),
    (f64::INFINITY, "null"),
    (f64::NEG_INFINITY, "null"),
    (f64::NAN, "null"),
    (f64::from_bits(1), "5e-324"),
    (f64::MAX, "1.7976931348623157e+308"),
];
const NOTES: &[&str] = &[
    "",
    "line\n\tbreak",
    "path\\a\\b",
    "quoted \"text\"",
    "\u{0}\u{1f}",
    "λ 🦀",
];

fn at() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(23, 59, 59, 12_345_678)
        .unwrap()
}

fn sink(name: &str) -> Liner {
    assert!(!std::path::Path::new(name).exists());
    Liner::new(name.into())
}

fn quote(text: &str) -> String {
    let mut s = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\t' => s.push_str("\\t"),
            '\r' => s.push_str("\\r"),
            '\u{8}' => s.push_str("\\b"),
            '\u{c}' => s.push_str("\\f"),
            c if c < ' ' => write!(s, "\\u{:04x}", c as u32).unwrap(),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

fn record(out: &mut Vec<u8>, time: &str, label: &str, ip: Ipv4Addr, tail: &str) {
    let [a, b, c, d] = ip.octets();
    writeln!(
        out,
        "[\"{time}\",[{},{{\"Ip\":\"{a}.{b}.{c}.{d}\"}},{tail}]]",
        quote(label)
    )
    .unwrap();
}

#[test]
fn producer_offsets() {
    type Brief = (&'static str, NodeIp, bool);
    type Count = (&'static str, NodeIp, Word);
    type Owned = (String, NodeIp, Word);
    type Transfer = (&'static str, NodeIp, Number);
    type Flagged = (&'static str, NodeIp, bool, Number);
    type Failure = (&'static str, NodeIp, Number, String);
    type Trouble = (&'static str, NodeIp, bool, Number, String);
    assert_eq!(size_of::<NodeIp>(), 4);
    assert_eq!(
        (
            size_of::<Brief>(),
            offset_of!(Brief, 1),
            offset_of!(Brief, 2)
        ),
        (24, 16, 20)
    );
    assert_eq!(
        (
            size_of::<Count>(),
            offset_of!(Count, 1),
            offset_of!(Count, 2)
        ),
        (32, 16, 24)
    );
    assert_eq!(
        (
            size_of::<Owned>(),
            offset_of!(Owned, 1),
            offset_of!(Owned, 2)
        ),
        (40, 24, 32)
    );
    assert_eq!(
        (
            size_of::<Transfer>(),
            offset_of!(Transfer, 1),
            offset_of!(Transfer, 2)
        ),
        (32, 16, 24)
    );
    assert_eq!(
        (
            size_of::<Flagged>(),
            offset_of!(Flagged, 1),
            offset_of!(Flagged, 2),
            offset_of!(Flagged, 3)
        ),
        (32, 16, 20, 24)
    );
    assert_eq!(
        (
            size_of::<Failure>(),
            offset_of!(Failure, 1),
            offset_of!(Failure, 2),
            offset_of!(Failure, 3)
        ),
        (56, 24, 16, 32)
    );
    assert_eq!(
        (
            size_of::<Trouble>(),
            offset_of!(Trouble, 1),
            offset_of!(Trouble, 2),
            offset_of!(Trouble, 3),
            offset_of!(Trouble, 4)
        ),
        (56, 24, 28, 16, 32)
    );
}

#[test]
fn fixed_events() {
    let mut liner = sink("events.jsonl");
    let mut out = buffer(1 << 20);
    let mut words = vec![u64::MAX];
    for i in 0..20 {
        let power = 10u64.pow(i);
        words.extend([power - 1, power, power + 1]);
    }
    let mut num = itoa::Buffer::new();
    let mut lines = 0;
    for pos in 0..4 {
        for byte in 0..=u8::MAX {
            let mut octets = [0, 9, 100, 255];
            octets[pos] = byte;
            let ip = Ipv4Addr::from(octets);
            assert_eq!(address_text(ip), format!("\"{ip}\"").as_bytes());
            for flag in [false, true] {
                let idx = pos * 256 + byte as usize;
                let (n, spelling) = MEASURES[idx % MEASURES.len()];
                let word = words[idx % words.len()];
                assert_eq!(decimal(word, &mut num), word.to_string());
                let text = NOTES[idx % NOTES.len()];
                let owned = format!("{REJECT}{text}");
                quorum_at(&mut liner, at(), Record((QUORUM, NodeIp(ip), Word(word))));
                record(&mut out, AT, QUORUM, ip, &word.to_string());
                reject_at(
                    &mut liner,
                    at(),
                    Record((owned.clone(), NodeIp(ip), Word(word))),
                );
                record(&mut out, AT, &owned, ip, &word.to_string());
                state_at(
                    &mut liner,
                    at(),
                    Record((STATE, NodeIp(ip), flag, Number(n))),
                );
                record(&mut out, AT, STATE, ip, &format!("{flag},{spelling}"));
                kvs_at(&mut liner, at(), Record((KVS, NodeIp(ip), Number(n))));
                record(&mut out, AT, KVS, ip, spelling);
                greeting_at(&mut liner, at(), Record((HELLO, NodeIp(ip), flag)));
                record(&mut out, AT, HELLO, ip, &flag.to_string());
                state_error_at(
                    &mut liner,
                    at(),
                    Record((STATE_ERROR, NodeIp(ip), flag, Number(n), text.into())),
                );
                record(
                    &mut out,
                    AT,
                    STATE_ERROR,
                    ip,
                    &format!("{flag},{spelling},{}", quote(text)),
                );
                kvs_error_at(
                    &mut liner,
                    at(),
                    Record((KVS_ERROR, NodeIp(ip), Number(n), text.into())),
                );
                record(
                    &mut out,
                    AT,
                    KVS_ERROR,
                    ip,
                    &format!("{spelling},{}", quote(text)),
                );
                lines += 7;
            }
        }
    }
    drop(liner);
    let actual = fs::read("events.jsonl").unwrap();
    assert_eq!(lines, 14336);
    assert_eq!(lines, actual.iter().filter(|&&b| b == 10).count());
    assert_eq!(actual.len(), out.len());
    assert_eq!(actual.iter().zip(&out).position(|(a, b)| a != b), None);
    println!("events.jsonl {lines} rows {} bytes", actual.len());
}

#[test]
fn clocked_events() {
    let mut w = Writer {
        prefix: "dated".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: at(),
        hour: None,
        flushed: false,
    };
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let msg = "interrupted";
    kvs_error(
        &mut w,
        Record((KVS_ERROR, NodeIp(ip), Number(1.25), msg.into())),
    );
    assert_eq!(w.last, at());
    assert!(!std::path::Path::new("dated").exists());
    w.liner = Some(sink("old"));
    let mut by_day = BTreeMap::<NaiveDate, Vec<u8>>::new();
    macro_rules! sample {
        ($f:ident,$input:expr,$label:expr,$tail:expr) => {
            let now = $f(&mut w, Record($input)).naive_utc();
            assert_eq!(w.last, now);
            record(
                by_day.entry(now.date()).or_default(),
                &format!("{now:?}"),
                $label,
                ip,
                $tail,
            );
        };
    }
    let reason = format!("{REJECT}test");
    sample!(greeting, (HELLO, NodeIp(ip), true), HELLO, "true");
    sample!(quorum, (QUORUM, NodeIp(ip), Word(3)), QUORUM, "3");
    sample!(
        reject,
        (reason.clone(), NodeIp(ip), Word(u64::MAX)),
        &reason,
        "18446744073709551615"
    );
    sample!(kvs, (KVS, NodeIp(ip), Number(-0.0)), KVS, "-0.0");
    sample!(
        state,
        (STATE, NodeIp(ip), false, Number(1.25)),
        STATE,
        "false,1.25"
    );
    sample!(
        kvs_error,
        (KVS_ERROR, NodeIp(ip), Number(7.5), msg.into()),
        KVS_ERROR,
        "7.5,\"interrupted\""
    );
    sample!(
        state_error,
        (STATE_ERROR, NodeIp(ip), true, Number(f64::NAN), msg.into()),
        STATE_ERROR,
        "true,null,\"interrupted\""
    );
    drop(w);
    for (date, expected) in by_day {
        assert_eq!(fs::read(format!("dated/{date:?}")).unwrap(), expected);
    }
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

struct Limit(Vec<u8>, usize);
impl Write for Limit {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(self.1 - self.0.len());
        if !bytes.is_empty() && n == 0 {
            return Err(io::Error::other("full"));
        }
        self.0.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn every_limit<T: Serialize>(value: Record<T>) -> usize
where
    Record<T>: Serialize,
{
    let plain = serde_json::to_vec(&value.0).unwrap();
    assert_eq!(
        serde_json::to_vec_pretty(&value).unwrap(),
        serde_json::to_vec_pretty(&value.0).unwrap()
    );
    for limit in 0..=plain.len() {
        let mut out = Limit(Vec::new(), limit);
        let result = serde_json::to_writer(&mut out, &value);
        assert_eq!(out.0, plain[..limit]);
        if limit == plain.len() {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().is_io());
        }
    }
    assert_eq!(serde_json::to_vec(&value).unwrap(), plain);
    plain.len() + 1
}

#[test]
fn short_writes() {
    let label = "quote\"\\\n\t\u{1}λ";
    let note = "text \r\n\"\\\u{8}λ";
    let ip = || NodeIp(Ipv4Addr::new(255, 0, 9, 100));
    let mut n = every_limit(Record((label, ip(), Word(0))));
    n += every_limit(Record((label.to_string(), ip(), Word(u64::MAX))));
    n += every_limit(Record((label, ip(), Number(f64::MAX))));
    n += every_limit(Record((label, ip(), Number(f64::NAN), note.to_owned())));
    for flag in [false, true] {
        n += every_limit(Record((label, ip(), flag)));
        n += every_limit(Record((label, ip(), flag, Number(-0.0))));
        n += every_limit(Record((label, ip(), flag, Number(0.125), note.to_owned())));
    }
    println!("{n} compact output limits");
}
