//! Exercise complete lines through the project writer. All peers, ranges
//! and errors come from test inputs. No socket is opened.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::*;
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::io::{self, Write};
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected latency sampler")
}

const RESPONSE: &str = "Rpc requester response";
const DROP: &str = "Dropping tcp stream";
const TIMEOUT: &str = "Rpc connection timed out";
const FIXED: &str = "2024-02-29T07:08:09.010203";

fn now() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(7, 8, 9, 10_203_000)
        .unwrap()
}

fn sink(path: &str) -> Liner {
    assert!(!std::path::Path::new(path).exists());
    Liner::new(path.to_owned())
}

fn query(n: u64, bytes: [u8; 32]) -> Query {
    Query {
        after_round: Round(n),
        until_block_hash: Wide(bytes),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::from("0x");
    for b in bytes {
        write!(&mut text, "{b:02x}").unwrap();
    }
    text
}

fn expected_range(q: &Query) -> String {
    let n = q.after_round.0;
    let key = hex(&q.until_block_hash.0);
    format!(r#"{{"after_round":{n},"until_block_hash":"{key}"}}"#)
}

fn check(path: &str, want: &str, rows: usize) {
    let got = fs::read(path).unwrap();
    assert_eq!(got.len(), want.len());
    assert_eq!(
        got.iter().zip(want.bytes()).position(|(&a, b)| a != b),
        None
    );
    assert_eq!(got.iter().filter(|&&b| b == 10).count(), rows);
    println!("{path} {rows} rows, {} bytes", got.len());
}

#[test]
fn count_hash_and_round_boundaries() {
    let mut numbers = vec![u64::MAX];
    for power in 0..20 {
        let n = 10u64.pow(power);
        numbers.extend([n - 1, n, n + 1]);
    }
    let mut out = sink("ok.jsonl");
    let mut expected = String::new();
    let mut tmp = itoa::Buffer::new();
    for n in numbers {
        assert_eq!(decimal(n, &mut tmp), n.to_string());
        for row in 0..=u8::MAX {
            let until = std::array::from_fn(|i| row.wrapping_add(i as u8));
            let hash = std::array::from_fn(|i| row.wrapping_sub((i * 7) as u8));
            let q = query(u64::MAX - n, until);
            let last = if row & 1 == 0 {
                None
            } else {
                Some(BlockHash(Wide(hash)))
            };
            let expect = if last.is_none() {
                "null".to_owned()
            } else {
                format!("\"{}\"", hex(&hash))
            };
            let x: Response<'_> = Report((
                RESPONSE,
                &q,
                Ok(Status {
                    n,
                    last_block_hash: last,
                }),
            ));
            response_at(&mut out, now(), &x);
            let range = expected_range(&q);
            writeln!(expected,r#"["{FIXED}",["{RESPONSE}",{range},{{"Ok":{{"n":{n},"last_block_hash":{expect}}}}}]]"#).unwrap();
            assert_eq!(x.0 .2.as_ref().ok().unwrap().n, n);
        }
    }
    drop(out);
    check("ok.jsonl", &expected, 61 * 256);
}

#[test]
fn identifiers_addresses_and_diagnostics() {
    let mut out = sink("server.jsonl");
    let mut expected = String::new();
    let mut count = 0;
    for n in 0..=u8::MAX {
        let key = std::array::from_fn(|i| n.rotate_left(i as u32 % 8).wrapping_add(i as u8));
        let ip4 = Ipv4Addr::new(192, 0, 2, n);
        let addresses = [
            SocketAddr::from((ip4, 0)),
            SocketAddr::from((ip4.to_ipv6_mapped(), u16::MAX)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, n as u16)),
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from([n; 16]),
                u16::MAX,
                31,
                u32::MAX,
            )),
        ];
        for (message, quoted) in [
            ("", r#""""#),
            ("line\nλ\"\\\t\0", r#""line\nλ\"\\\t\u0000""#),
        ] {
            let d = Report((DROP, Key(key), message.to_string()));
            disconnect_at(&mut out, now(), &d);
            writeln!(
                expected,
                r#"["{FIXED}",["{DROP}","{}",{quoted}]]"#,
                hex(&key)
            )
            .unwrap();
            assert_eq!(d.0 .1 .0, key);
            assert_eq!(d.0 .2, message);
            count += 1;
            for address in addresses {
                let x = (TIMEOUT, address, message.to_string());
                expiry_at(&mut out, now(), &x);
                writeln!(
                    expected,
                    r#"["{FIXED}",["{TIMEOUT}","{address}",{quoted}]]"#
                )
                .unwrap();
                assert_eq!(x.1, address);
                assert_eq!(x.2, message);
                count += 1;
            }
        }
    }
    drop(out);
    assert_eq!(count, 2560);
    check("server.jsonl", &expected, count);
}

#[test]
fn borrowed_errors_are_reusable() {
    let q = query(67, [255; 32]);
    let range = expected_range(&q);
    let mut out = sink("err.jsonl");
    let mut expected = String::new();
    use ConsensusError::*;
    let examples = [
        (RpcNotFound, r#""RpcNotFound""#),
        (RpcNoPeerResponse, r#""RpcNoPeerResponse""#),
        (RpcBadResponse, r#""RpcBadResponse""#),
        (RpcPeer("err\nλ".into()), r#"{"RpcPeer":"err\nλ"}"#),
        (RpcRequest("bad\"".into()), r#"{"RpcRequest":"bad\""}"#),
        (
            BlockTcQcRound {
                qc_round: Round(12),
            },
            r#"{"BlockTcQcRound":{"qc_round":12}}"#,
        ),
        (
            NodeMsgDeserialize(Ipv4Addr::new(192, 0, 2, 1)),
            r#"{"NodeMsgDeserialize":"192.0.2.1"}"#,
        ),
    ];
    for (err, json) in &examples {
        let x = Report((RESPONSE, &q, Err(err)));
        for _ in 0..2 {
            response_at(&mut out, now(), &x);
            writeln!(
                expected,
                r#"["{FIXED}",["{RESPONSE}",{range},{{"Err":{json}}}]]"#
            )
            .unwrap();
        }
        assert!(std::ptr::eq(*x.0 .2.as_ref().err().unwrap(), err));
    }
    drop(out);
    check("err.jsonl", &expected, examples.len() * 2);
}

#[test]
fn layout_and_rotating_writer() {
    type ResultFields = (
        &'static str,
        &'static Query,
        Result<Status, &'static ConsensusError>,
    );
    type IdFields = (&'static str, Key, String);
    assert_eq!(size_of::<Query>(), 40);
    assert_eq!(offset_of!(Query, after_round), 32);
    assert_eq!(offset_of!(Status, last_block_hash), 8);
    assert_eq!(
        (offset_of!(ResultFields, 1), offset_of!(ResultFields, 2)),
        (16, 24)
    );
    assert_eq!((offset_of!(IdFields, 1), offset_of!(IdFields, 2)), (16, 48));
    assert_eq!(
        (
            offset_of!(Expiry, 0),
            offset_of!(Expiry, 1),
            offset_of!(Expiry, 2)
        ),
        (32, 0, 48)
    );
    assert_eq!(size_of::<Response>(), 72);
    assert_eq!(size_of::<Disconnect>(), 72);
    assert_eq!(size_of::<Expiry>(), 72);
    let mut writer = Writer {
        prefix: "dated".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: now(),
        hour: None,
        flushed: false,
    };
    let range = query(1, [2; 32]);
    let reply = Report((
        RESPONSE,
        &range,
        Ok(Status {
            n: 42,
            last_block_hash: None,
        }),
    ));
    let note = Report((DROP, Key([3; 32]), "why".into()));
    let socket = (
        TIMEOUT,
        SocketAddr::from(([192, 0, 2, 8], 25)),
        "timeout".into(),
    );
    response(&mut writer, &reply);
    disconnect(&mut writer, &note);
    expiry(&mut writer, &socket);
    assert_eq!(writer.last, now());
    assert!(!std::path::Path::new("dated").exists());
    writer.liner = Some(sink("old"));
    let mut files = std::collections::BTreeMap::<NaiveDate, String>::new();
    for (stamp, line) in [
        (
            response(&mut writer, &reply),
            serde_json::to_string(&reply.0).unwrap(),
        ),
        (
            disconnect(&mut writer, &note),
            serde_json::to_string(&note.0).unwrap(),
        ),
        (
            expiry(&mut writer, &socket),
            serde_json::to_string(&socket).unwrap(),
        ),
    ] {
        writeln!(
            files.entry(stamp.date()).or_default(),
            r#"["{stamp:?}",{line}]"#
        )
        .unwrap();
    }
    drop(writer);
    for (date, want) in files {
        assert_eq!(
            fs::read(format!("dated/{date:?}")).unwrap(),
            want.as_bytes()
        );
    }
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

struct Limit(Vec<u8>, usize);
impl Write for Limit {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len().min(self.1 - self.0.len());
        if !b.is_empty() && n == 0 {
            return Err(io::Error::other("full"));
        }
        self.0.extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn cuts<T: Serialize, U: Serialize>(value: &T, ordinary: &U) -> usize {
    let reference = serde_json::to_vec(ordinary).unwrap();
    assert_eq!(serde_json::to_vec(value).unwrap(), reference);
    assert_eq!(
        serde_json::to_string_pretty(value).unwrap(),
        serde_json::to_string_pretty(ordinary).unwrap()
    );
    for n in 0..=reference.len() {
        let mut sink = Limit(buffer(n), n);
        let result = serde_json::to_writer(&mut sink, value);
        assert_eq!(sink.0, reference[..n]);
        if n == reference.len() {
            result.unwrap()
        } else {
            assert!(result.unwrap_err().is_io())
        }
    }
    reference.len() + 1
}
#[test]
fn all_compact_output_limits() {
    let q = query(u64::MAX, [0x0f; 32]);
    let label = "label\"\\λ\t\u{1}";
    let err = ConsensusError::RpcRequest("bad\nrequest".into());
    let failed: Response<'_> = Report((label, &q, Err(&err)));
    let ok: Response<'_> = Report((
        label,
        &q,
        Ok(Status {
            n: u64::MAX,
            last_block_hash: Some(BlockHash(Wide([9; 32]))),
        }),
    ));
    let drop: Disconnect = Report((label, Key([254; 32]), "closed\n".into()));
    let timeout: Expiry = (
        label,
        SocketAddr::from((Ipv6Addr::LOCALHOST, u16::MAX)),
        "late\t".into(),
    );
    let total = cuts(&failed, &failed.0)
        + cuts(&ok, &ok.0)
        + cuts(&drop, &drop.0)
        + cuts(&timeout, &timeout);
    println!("{total} output limits");
}

#[test]
fn requester_projection() {
    use std::io::Read;
    let data = fs::read("projection.bin").unwrap();
    let mut bytes = data.as_slice();
    let mut liner = sink("requester.jsonl");
    let err = ConsensusError::RpcNoPeerResponse;
    let mut counts = [0usize; 3];
    for index in 0..309 {
        let (&flag, rest) = bytes.split_first().unwrap();
        bytes = rest;
        counts[usize::from(flag)] += 1;
        let result = if flag == 2 {
            Err(&err)
        } else {
            let mut word = [0; 8];
            bytes.read_exact(&mut word).unwrap();
            let n = u64::from_le_bytes(word);
            let last_block_hash = if flag == 1 {
                let mut hash = [0; 32];
                bytes.read_exact(&mut hash).unwrap();
                Some(BlockHash(Wide(hash)))
            } else {
                None
            };
            Ok(Status { n, last_block_hash })
        };
        let q = query(index, [0x42; 32]);
        response_at(&mut liner, now(), &Report((RESPONSE, &q, result)));
    }
    assert!(bytes.is_empty());
    assert_eq!(counts, [2, 302, 5]);
    println!("requester flags {counts:?}");
}
