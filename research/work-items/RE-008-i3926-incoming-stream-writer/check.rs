//! Synthetic values only. Construct addresses in memory. No socket is opened.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::{buffer, note, retain, stream, write_at, Key, Stream, Title};
use std::{
    fs,
    hint::black_box,
    io::Write,
    mem::{offset_of, size_of},
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler path")
}

fn at() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(1, 2, 3, 456_789_123)
        .unwrap()
}

fn incoming(key: [u8; 32], sock: SocketAddr) -> Stream {
    Stream {
        title: Title("Incoming tcp stream"),
        key: Key(key),
        sock,
    }
}

fn sink(name: &str) -> Liner {
    assert!(!std::path::Path::new(name).exists());
    Liner::new(name.to_owned())
}

fn expected(out: &mut Vec<u8>, time: &str, bytes: &[u8; 32], address: &str) {
    write!(out, "[\"{time}\",[\"Incoming tcp stream\",\"0x").unwrap();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    writeln!(out, "\",\"{address}\"]]").unwrap();
}

#[test]
fn check_the_transfer_and_two_calls() {
    assert_eq!(size_of::<Stream>(), 80);
    assert_eq!(size_of::<(node::diag::Stamp, Stream)>(), 96);
    assert_eq!(offset_of!(Stream, title), 0);
    assert_eq!(offset_of!(Stream, key), 16);
    assert_eq!(offset_of!(Stream, sock), 48);
    let mut w = Writer {
        prefix: "clock".to_owned(),
        rest: [0; 6],
        liner: Some(sink("previous.jsonl")),
        date: NaiveDate::MIN,
        last: at(),
        hour: None,
        flushed: false,
    };
    let address = "192.0.2.1:65535";
    let peer: SocketAddr = address.parse().unwrap();
    let sample = stream(&mut w, incoming([0; 32], peer));
    assert_eq!(w.last, sample);
    assert_eq!(w.date, sample.date());
    let next = note(&mut w, ("same formatter", peer, "end".into()));
    drop(w);
    let mut out = buffer(256);
    expected(&mut out, &format!("{sample:?}"), &[0; 32], address);
    if next.date() != sample.date() {
        assert_eq!(fs::read(format!("clock/{:?}", sample.date())).unwrap(), out);
        out.clear();
    }
    writeln!(
        out,
        "[\"{next:?}\",[\"same formatter\",\"{address}\",\"end\"]]"
    )
    .unwrap();
    assert_eq!(fs::read(format!("clock/{:?}", next.date())).unwrap(), out);
    assert!(fs::read("previous.jsonl").unwrap().is_empty());
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

#[test]
fn address_and_identifier_boundaries() {
    let peer = Ipv6Addr::new(
        0x2001, 0xdb80, 0xffff, 0xfffe, 0xfffd, 0xfffc, 0xfffb, 0xfffa,
    );
    let longest = "[2001:db80:ffff:fffe:fffd:fffc:fffb:fffa%4294967295]:65535";
    let v4 = "255.255.255.255:65535";
    assert_eq!((v4.len(), longest.len()), (21, 58));
    let endpoints = [
        ("0.0.0.0:0".parse().unwrap(), "0.0.0.0:0"),
        (v4.parse().unwrap(), v4),
        ("192.0.2.11:9".parse().unwrap(), "192.0.2.11:9"),
        ("[::]:0".parse().unwrap(), "[::]:0"),
        ("[::1]:443".parse().unwrap(), "[::1]:443"),
        ("[2001:db8::1]:80".parse().unwrap(), "[2001:db8::1]:80"),
        (
            "[::ffff:192.0.2.1]:10".parse().unwrap(),
            "[::ffff:192.0.2.1]:10",
        ),
        (
            SocketAddr::V6(SocketAddrV6::new(peer, u16::MAX, 7, u32::MAX)),
            longest,
        ),
    ];
    let mut file = sink("rows.jsonl");
    let mut out = buffer(1 << 18);
    let mut count = 0;
    for (addr, text) in endpoints {
        for n in 0..=u8::MAX {
            // Every byte value at every position, including leading zeros.
            let bytes = std::array::from_fn(|i| n.wrapping_add(i as u8));
            write_at(&mut file, at(), incoming(bytes, addr));
            expected(&mut out, "2024-02-29T01:02:03.456789123", &bytes, text);
            count += 1;
        }
    }
    drop(file);
    let actual = fs::read("rows.jsonl").unwrap();
    assert_eq!(actual.len(), out.len());
    assert_eq!(actual.iter().zip(&out).position(|(x, y)| x != y), None);
    assert_eq!(actual.iter().filter(|x| **x == b'\n').count(), count);
    assert_eq!(count, 2048);
    println!("{count} fixed-clock rows, {} bytes", actual.len());
}

#[test]
fn preserve_label_escaping_and_final_lf() {
    let mut record = incoming([0xff; 32], "[::1]:0".parse().unwrap());
    record.title = Title("x\"\\\n\t\u{1}λ");
    let mut file = sink("escaped.jsonl");
    write_at(&mut file, at(), record);
    drop(file);
    let line = concat!(
        r#"["2024-02-29T01:02:03.456789123",["x\"\\\n\t\u0001λ","0x"#,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        r#"","[::1]:0"]]"#,
        "\n"
    );
    assert_eq!(fs::read_to_string("escaped.jsonl").unwrap(), line);
}
