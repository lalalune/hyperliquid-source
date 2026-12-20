//! Deterministic records from local consensus outcomes and synthetic values.
use base::records::Liner;
use chrono::NaiveDateTime;
use node::diag::*;
use serde::Serialize;
use std::{
    fmt::Write as _,
    fs,
    hint::black_box,
    io::{self, Write},
    mem::{offset_of, size_of},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler path")
}

const LOCAL: &str = "add_tx";
const REMOTE: &str = "add_rpc_tx";
const BLOCK: &str = "register_block";
const EVICT: &str = "evicting displaced block";
const MISSING: &str = "store_block unknown tx hashes";
const TIME: &str = "2026-12-16T00:12:57";
fn now() -> NaiveDateTime {
    TIME.parse().unwrap()
}
fn sink(n: &str) -> Liner {
    assert!(!std::path::Path::new(n).exists());
    Liner::new(n.into())
}
fn hex(bytes: &[u8]) -> String {
    let mut s = String::from("0x");
    for b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}
fn decode<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}
fn full(s: &str) -> BlockHash {
    BlockHash(Wide(decode(s)))
}

#[test]
fn layout() {
    type L = (&'static str, Key, Peer, &'static str);
    type R = (&'static str, Key, Key, &'static str);
    type E = (&'static str, Key, String);
    type B = (&'static str, Key, &'static Registration);
    type V = (&'static str, &'static Vec<&'static Key>);
    assert_eq!(size_of::<Key>(), 32);
    assert_eq!(size_of::<Peer>(), 20);
    assert_eq!(size_of::<Stamp>(), 12);
    assert_eq!(
        (offset_of!(L, 1), offset_of!(L, 2), offset_of!(L, 3)),
        (16, 48, 72)
    );
    assert_eq!(
        (offset_of!(R, 1), offset_of!(R, 2), offset_of!(R, 3)),
        (16, 48, 80)
    );
    assert_eq!(offset_of!(E, 2), 48);
    assert_eq!(offset_of!(B, 2), 48);
    assert_eq!(offset_of!(V, 1), 16);
    assert_eq!(offset_of!((Stamp, Local), 1), 16);
    assert_eq!(offset_of!((Stamp, Remote), 1), 16);
    assert_eq!(offset_of!((Stamp, RegistrationRow<'static>), 1), 16);
    assert_eq!(offset_of!((Stamp, Unknown<'static>), 1), 16);
    assert_eq!(offset_of!((Stamp, Eviction), 1), 16);
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

#[test]
fn trace_outcomes() {
    use ConsensusError::*;
    let mut output = sink("recorded.jsonl");
    let mut counts = [0; 4];
    for line in fs::read_to_string("observed.tsv").unwrap().lines() {
        let parts: Vec<_> = line.split('\t').collect();
        let key = parts[2];
        match parts[1] {
            "local" => {
                local_at(
                    &mut output,
                    now(),
                    Event((LOCAL, Key(decode(key)), Peer(decode(parts[3])), "ok")),
                );
                counts[0] += 1;
            }
            "eviction" => {
                // The display convention here is synthetic. The static trace
                // binds the text argument, not the formatter producing it.
                eviction_at(
                    &mut output,
                    now(),
                    Event((EVICT, Key(decode(key)), format!("0x{key}"))),
                );
                counts[1] += 1;
            }
            "unknown" => {
                let keys: Vec<_> = parts[2..].iter().map(|s| Key(decode(s))).collect();
                let refs: Vec<_> = keys.iter().collect();
                unknown_at(&mut output, now(), Event((MISSING, &refs)));
                counts[2] += 1;
            }
            "register" => {
                let reg = match &parts[3..] {
                    ["registered", "-"] => Registration::Registered(None),
                    ["registered", prior] => Registration::Registered(Some(full(prior))),
                    ["not_new"] => Registration::NotNew(BlockAlreadyRegistered(full(key))),
                    ["stale", round, last] => Registration::NotNew(BadBlockRound {
                        block_round: Round(round.parse().unwrap()),
                        last_commit_round: Round(last.parse().unwrap()),
                    }),
                    ["conflict", old] => Registration::Equivocation(Conflict(Equivocation {
                        known_block: format!("0x{old}"),
                        new_block: format!("0x{key}"),
                    })),
                    _ => panic!("unexpected registration result"),
                };
                registration_at(&mut output, now(), Event((BLOCK, Key(decode(key)), &reg)));
                counts[3] += 1;
            }
            _ => panic!("unexpected observer event"),
        }
    }
    drop(output);
    assert_eq!(counts, [7, 2, 4, 47]);
    let body = fs::read("recorded.jsonl").unwrap();
    assert_eq!(body.iter().filter(|&&b| b == 10).count(), 60);
    println!("{counts:?} observer events, {} bytes", body.len());
}

#[test]
fn widths_and_tokens() {
    let mut output = sink("widths.jsonl");
    let mut expected = String::new();
    for n in 0..=u8::MAX {
        let hash = std::array::from_fn(|i| n.wrapping_add(i as u8));
        let other = std::array::from_fn(|i| n.wrapping_sub(7 * i as u8));
        let address = std::array::from_fn(|i| n.rotate_right(i as u32 % 8));
        local_at(
            &mut output,
            now(),
            Event((LOCAL, Key(hash), Peer(address), "ok")),
        );
        writeln!(
            expected,
            r#"["{TIME}",["add_tx","{}","{}","ok"]]"#,
            hex(&hash),
            hex(&address)
        )
        .unwrap();
        for status in ["known", "added"] {
            remote_at(
                &mut output,
                now(),
                Event((REMOTE, Key(hash), Key(other), status)),
            );
            writeln!(
                expected,
                r#"["{TIME}",["add_rpc_tx","{}","{}","{status}"]]"#,
                hex(&hash),
                hex(&other)
            )
            .unwrap();
        }
        for (value, quoted) in [
            ("", r#""""#),
            ("discarded\u{1}λ\"\\\n", r#""discarded\u0001λ\"\\\n""#),
        ] {
            eviction_at(&mut output, now(), Event((EVICT, Key(hash), value.into())));
            writeln!(
                expected,
                r#"["{TIME}",["{EVICT}","{}",{quoted}]]"#,
                hex(&hash)
            )
            .unwrap();
        }
        let prior = if n % 2 == 0 {
            None
        } else {
            Some(BlockHash(Wide(other)))
        };
        let want = if prior.is_none() {
            "null".into()
        } else {
            format!("\"{}\"", hex(&other))
        };
        let outcome = Registration::Registered(prior);
        registration_at(&mut output, now(), Event((BLOCK, Key(hash), &outcome)));
        writeln!(
            expected,
            r#"["{TIME}",["{BLOCK}","{}",{{"Registered":{want}}}]]"#,
            hex(&hash)
        )
        .unwrap();
    }
    drop(output);
    check("widths.jsonl", expected, 1536);
}

fn check(name: &str, expected: String, count: usize) {
    let body = fs::read(name).unwrap();
    assert_eq!(body.len(), expected.len());
    assert_eq!(
        body.iter().zip(expected.bytes()).position(|(&x, y)| x != y),
        None
    );
    assert_eq!(body.iter().filter(|&&b| b == 10).count(), count);
    println!("{count} rows {name} {} bytes", body.len());
}

#[test]
fn referenced_sequence() {
    let mut output = sink("lists.jsonl");
    let mut expected = String::new();
    let keys: Vec<_> = (0..=u8::MAX).map(|n| Key([n; 32])).collect();
    for n in [0, 1, 2, 3, 8, 63, 127, 128, 255, 256, 1024] {
        let refs: Vec<_> = (0..n).map(|index| &keys[index % 256]).collect();
        unknown_at(&mut output, now(), Event((MISSING, &refs)));
        let list = refs
            .iter()
            .map(|value| format!("\"{}\"", hex(&value.0)))
            .collect::<Vec<_>>()
            .join(",");
        writeln!(expected, r#"["{TIME}",["{MISSING}",[{list}]]]"#).unwrap();
    }
    drop(output);
    check("lists.jsonl", expected, 11);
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
fn cuts<T: Serialize>(row: Event<T>) -> usize
where
    Event<T>: Serialize,
{
    let want = serde_json::to_vec(&row.0).unwrap();
    assert_eq!(serde_json::to_vec(&row).unwrap(), want);
    assert_eq!(
        serde_json::to_string_pretty(&row).unwrap(),
        serde_json::to_string_pretty(&row.0).unwrap()
    );
    for limit in 0..=want.len() {
        let mut out = Short(buffer(limit), limit);
        let status = serde_json::to_writer(&mut out, &row);
        assert_eq!(out.0, &want[..limit]);
        if limit == want.len() {
            status.unwrap()
        } else {
            assert!(status.unwrap_err().is_io());
        }
    }
    want.len() + 1
}

#[test]
fn fallible_sinks() {
    let label = "escaped\"\\\tλ\0";
    let mut total = cuts(Event((label, Key([0; 32]), Peer([255; 20]), "ok")));
    total += cuts(Event((label, Key([1; 32]), Key([0; 32]), "known")));
    total += cuts(Event((label, Key([1; 32]), "a\nb".to_string())));
    let value = Registration::NotNew(ConsensusError::BlockAlreadyRegistered(BlockHash(Wide(
        [2; 32],
    ))));
    total += cuts(Event((label, Key([3; 32]), &value)));
    let a = Key([4; 32]);
    total += cuts(Event((label, &vec![&a, &a])));
    println!("{total} compact output limits");
}
