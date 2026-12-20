//! All addresses, error strings and clock samples are local test inputs.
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

const CLOSE: &str = "dropping connection";
const AGE: &str = "max connection age reached";
const FAILED: &str = "closing gossip stream because failed to verify peer";
const READ: &str = "could not read tcp greeting";
const TIMEOUT: &str = "connection checks timed out";
const HANDLE: &str = "handle_stream_connection";
const REJECT: &str = "could not send rejection greeting";
const REQUEST: &str = "request";
const NOW: &str = "2024-02-29T23:59:59.012345678";
const PREVIOUS: &str = "2024-02-29T00:01:23.400";
const NOTES: &[&str] = &[
    "",
    "refused",
    "one\nmore\tline",
    "\\escaped\"",
    "\u{0}\u{1f}",
    "λ",
    "🦀",
];

fn at() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(23, 59, 59, 12_345_678)
        .unwrap()
}

fn previous() -> NaiveDateTime {
    at().date().and_hms_milli_opt(0, 1, 23, 400).unwrap()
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

fn expected(
    out: &mut Vec<u8>,
    time: &str,
    label: &str,
    ip: Ipv4Addr,
    object: bool,
    tail: Option<&str>,
) {
    let [a, b, c, d] = ip.octets();
    let address = format!("\"{a}.{b}.{c}.{d}\"");
    let encoded = if object {
        format!("{{\"Ip\":{address}}}")
    } else {
        address
    };
    write!(out, "[\"{time}\",[{},{}", quote(label), encoded).unwrap();
    if let Some(content) = tail {
        write!(out, ",{content}").unwrap();
    }
    out.extend_from_slice(b"]]\n");
}

fn request(n: usize, a: u64, b: u64) -> (GossipRpcRequest, String) {
    match n % 3 {
        0 => (
            GossipRpcRequest::ClientBlocks {
                start_round: Round(a),
                end_round: Round(b),
            },
            format!("{{\"ClientBlocks\":{{\"start_round\":{a},\"end_round\":{b}}}}}"),
        ),
        1 => (GossipRpcRequest::Peers, quote("Peers")),
        _ => (GossipRpcRequest::GossipStatus, quote("GossipStatus")),
    }
}

#[test]
fn record_layout() {
    type Tag = &'static str;
    type Plain = (Tag, Ipv4Addr);
    type Ref = (Tag, NodeIp, Tag);
    type Message = (Tag, Ipv4Addr, String);
    type Wrapped = (Tag, NodeIp, String);
    type Full = (Tag, NodeIp, String, Word, Stamp);
    type Rpc = (Tag, Ipv4Addr, GossipRpcRequest, String);
    assert_eq!(size_of::<NodeIp>(), 4);
    assert_eq!((size_of::<Plain>(), offset_of!(Plain, 1)), (24, 16));
    assert_eq!(
        (size_of::<Ref>(), offset_of!(Ref, 1), offset_of!(Ref, 2)),
        (40, 16, 24)
    );
    assert_eq!(
        (
            size_of::<Message>(),
            offset_of!(Message, 1),
            offset_of!(Message, 2)
        ),
        (48, 16, 24)
    );
    assert_eq!(
        (
            size_of::<Wrapped>(),
            offset_of!(Wrapped, 1),
            offset_of!(Wrapped, 2)
        ),
        (48, 16, 24)
    );
    assert_eq!(
        (
            size_of::<Full>(),
            offset_of!(Full, 0),
            offset_of!(Full, 1),
            offset_of!(Full, 2),
            offset_of!(Full, 3),
            offset_of!(Full, 4)
        ),
        (64, 24, 48, 0, 40, 52)
    );
    assert_eq!(size_of::<GossipRpcRequest>(), 24);
    assert_eq!(
        (
            size_of::<Rpc>(),
            offset_of!(Rpc, 0),
            offset_of!(Rpc, 1),
            offset_of!(Rpc, 2),
            offset_of!(Rpc, 3)
        ),
        (72, 24, 40, 0, 48)
    );
}

#[test]
fn fixed_reports() {
    let mut file = sink("addresses.jsonl");
    let mut out = buffer(1 << 20);
    let mut numbers = vec![u64::MAX];
    for n in 0..20 {
        let j = 10u64.pow(n);
        numbers.extend([j - 1, j, j + 1]);
    }
    let mut tmp = itoa::Buffer::new();
    let mut count = 0;
    for pos in 0..4 {
        for n in 0..=u8::MAX {
            let i = pos * 256 + n as usize;
            let mut octets = [0, 9, 100, 255];
            octets[pos] = n;
            let ip = Ipv4Addr::from(octets);
            assert_eq!(address_text(ip), format!("\"{ip}\"").as_bytes());
            let w = numbers[i % numbers.len()];
            let end = numbers[(2 * i + 5) % numbers.len()];
            assert_eq!(decimal(w, &mut tmp), w.to_string());
            let msg = NOTES[i % NOTES.len()];
            let text = quote(msg);
            age_at(&mut file, at(), Record((CLOSE, NodeIp(ip), AGE)));
            expected(&mut out, NOW, CLOSE, ip, true, Some(&quote(AGE)));
            for label in [FAILED, REJECT] {
                failed_at(&mut file, at(), Record((label, NodeIp(ip), msg.to_owned())));
                expected(&mut out, NOW, label, ip, true, Some(&text));
            }
            for label in [TIMEOUT, HANDLE] {
                check_ip_at(&mut file, at(), Record((label, ip)));
                expected(&mut out, NOW, label, ip, false, None);
            }
            for label in [READ, REQUEST] {
                read_error_at(&mut file, at(), Record((label, ip, msg.to_owned())));
                expected(&mut out, NOW, label, ip, false, Some(&text));
            }
            disconnect_at(
                &mut file,
                at(),
                Record((
                    CLOSE,
                    NodeIp(ip),
                    msg.to_owned(),
                    Word(w),
                    Stamp(previous()),
                )),
            );
            expected(
                &mut out,
                NOW,
                CLOSE,
                ip,
                true,
                Some(&format!("{text},{w},\"{PREVIOUS}\"")),
            );
            for variant in 0..3 {
                let (data, plain) = request(variant, w, end);
                request_error_at(&mut file, at(), Record((REQUEST, ip, data, msg.to_owned())));
                expected(
                    &mut out,
                    NOW,
                    REQUEST,
                    ip,
                    false,
                    Some(&format!("{plain},{text}")),
                );
            }
            count += 11;
        }
    }
    drop(file);
    let actual = fs::read("addresses.jsonl").unwrap();
    assert_eq!(count, 11264);
    assert_eq!(actual.iter().filter(|&&b| b == 10).count(), count);
    assert_eq!(actual.len(), out.len());
    assert_eq!(actual.iter().zip(&out).position(|(a, b)| a != b), None);
    println!("addresses.jsonl {count} rows {} bytes", actual.len());
}

#[test]
fn clocked_paths() {
    let mut w = Writer {
        prefix: "dated".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: at(),
        hour: None,
        flushed: false,
    };
    let ip = Ipv4Addr::new(192, 0, 2, 7);
    let text = "failed";
    failed(&mut w, Record((FAILED, NodeIp(ip), text.to_owned())));
    assert_eq!(w.last, at());
    assert!(!std::path::Path::new("dated").exists());
    w.liner = Some(sink("old"));
    let mut files = BTreeMap::<NaiveDate, Vec<u8>>::new();
    macro_rules! sample {
        ($entry:ident,$value:expr,$label:expr,$wrapped:expr,$tail:expr) => {
            let now = $entry(&mut w, Record($value)).naive_utc();
            assert_eq!(w.last, now);
            expected(
                files.entry(now.date()).or_default(),
                &format!("{now:?}"),
                $label,
                ip,
                $wrapped,
                $tail,
            );
        };
    }
    sample!(
        age,
        (CLOSE, NodeIp(ip), AGE),
        CLOSE,
        true,
        Some(&quote(AGE))
    );
    sample!(
        failed,
        (REJECT, NodeIp(ip), text.into()),
        REJECT,
        true,
        Some(&quote(text))
    );
    sample!(check_ip, (TIMEOUT, ip), TIMEOUT, false, None);
    sample!(
        read_error,
        (READ, ip, text.into()),
        READ,
        false,
        Some(&quote(text))
    );
    sample!(
        disconnect,
        (CLOSE, NodeIp(ip), text.into(), Word(9), Stamp(previous())),
        CLOSE,
        true,
        Some(&format!("\"failed\",9,\"{PREVIOUS}\""))
    );
    sample!(
        request_error,
        (REQUEST, ip, GossipRpcRequest::Peers, text.into()),
        REQUEST,
        false,
        Some("\"Peers\",\"failed\"")
    );
    drop(w);
    for (date, rows) in files {
        assert_eq!(fs::read(format!("dated/{date:?}")).unwrap(), rows);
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
    let label = "\"\\\0\ttest";
    let msg = "text\r\n🦀λ";
    let ip = Ipv4Addr::new(255, 0, 9, 100);
    let mut count = every_limit(Record((label, NodeIp(ip), msg)));
    count += every_limit(Record((label, NodeIp(ip), msg.to_string())));
    count += every_limit(Record((label, ip)));
    count += every_limit(Record((label, ip, msg.to_string())));
    count += every_limit(Record((
        label,
        NodeIp(ip),
        msg.to_owned(),
        Word(u64::MAX),
        Stamp(previous()),
    )));
    for i in 0..3 {
        count += every_limit(Record((
            label,
            ip,
            request(i, u64::MAX, 0).0,
            msg.to_owned(),
        )));
    }
    println!("{count} compact output limits");
}

#[cfg(not(ordinary))]
#[test]
fn escaped_contents_match_the_quoted_label() {
    // The two independent formatter uses must encode the interior bytes
    // without introducing a second pair of quotes.
    for text in NOTES {
        let quoted = quote(text);
        let mut a = Vec::new();
        let mut b = Vec::new();
        escape(&mut a, text).unwrap();
        base::records::escape(&mut b, &text.to_string()).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, quoted.as_bytes()[1..quoted.len() - 1]);
    }
}
