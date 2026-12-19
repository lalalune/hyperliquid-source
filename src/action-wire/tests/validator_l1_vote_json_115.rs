//! ValidatorL1VoteAction JSON text of the three #115 serde_json serializers 0x50cee10 (indented), 0x50d20a0 (compact)
//! and 0x46d1dd0 (indented), interpreted from the pinned ELF by
//! research/work-items/RE-010-i3912-validator-l1-vote-json-bytes/verify.py on the values of the rmp packet plus four
//! escape strings. The crate has no JSON writer; this test renders `NestedAction::ValidatorL1Vote(..).encode(Map)`
//! (the struct-map MessagePack form, which the rmp test ties to #115) with serde_json's formatter and escape rules and
//! requires the #115 text, so the crate's value model is the one #115's JSON writers serialize.
use action_wire::user::{
    nested::{
        outcome::{EvmRebalance, ValidatorL1Vote as Vote},
        NestedAction,
    },
    ContainerMode,
};
use std::collections::BTreeMap;

const JSON: &str = include_str!(
    "../../../research/work-items/RE-010-i3912-validator-l1-vote-json-bytes/vectors.tsv"
);
const RMP: &str = include_str!(
    "../../../research/work-items/RE-010-i3912-validator-l1-vote-rmp-bytes/vectors.tsv"
);

/// Hex, where `{xx*count}` stands for `count` bytes `xx` (both verify.py scripts write runs of 64 or more that way).
fn hex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(run) = rest.strip_prefix('{') {
            let end = run.find('}').unwrap();
            let (byte, count) = run[..end].split_once('*').unwrap();
            let byte = u8::from_str_radix(byte, 16).unwrap();
            out.extend(std::iter::repeat_n(byte, count.parse().unwrap()));
            rest = &run[end + 1..];
        } else {
            out.push(u8::from_str_radix(&rest[..2], 16).unwrap());
            rest = &rest[2..];
        }
    }
    out
}
fn address(bytes: &[u8]) -> [u8; 20] {
    bytes.try_into().unwrap()
}
fn flag(text: &str) -> bool {
    match text {
        "0" => false,
        "1" => true,
        _ => panic!("flag {text}"),
    }
}

/// A MessagePack value (maps keep their order).
enum Value {
    Nil,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

fn unpack(data: &[u8], at: &mut usize) -> Value {
    let b = data[*at];
    *at += 1;
    let mut take = |n: usize| {
        let s = &data[*at..*at + n];
        *at += n;
        s
    };
    match b {
        0x00..=0x7f => Value::Int(b.into()),
        0x80..=0x8f => map(data, at, (b & 0xf).into()),
        0x90..=0x9f => array(data, at, (b & 0xf).into()),
        0xa0..=0xbf => {
            let n = (b & 0x1f).into();
            Value::Str(String::from_utf8(take(n).to_vec()).unwrap())
        }
        0xc0 => Value::Nil,
        0xc2 => Value::Bool(false),
        0xc3 => Value::Bool(true),
        0xcc..=0xcf => {
            let n = 1 << (b - 0xcc);
            Value::Int(be(take(n)).into())
        }
        0xd0..=0xd3 => {
            let n = 1 << (b - 0xd0);
            let raw = be(take(n));
            let bits = 8 * n as u32;
            Value::Int(((raw << (64 - bits)) as i64 >> (64 - bits)).into())
        }
        0xd9..=0xdb => {
            let w = 1 << (b - 0xd9);
            let n = be(take(w)) as usize;
            Value::Str(String::from_utf8(take(n).to_vec()).unwrap())
        }
        0xdc | 0xdd => {
            let n = be(take(if b == 0xdc { 2 } else { 4 })) as usize;
            array(data, at, n)
        }
        0xde | 0xdf => {
            let n = be(take(if b == 0xde { 2 } else { 4 })) as usize;
            map(data, at, n)
        }
        0xe0..=0xff => Value::Int(i128::from(b as i8)),
        other => panic!("MessagePack marker {other:#x}"),
    }
}
fn array(data: &[u8], at: &mut usize, n: usize) -> Value {
    Value::Array((0..n).map(|_| unpack(data, at)).collect())
}
fn map(data: &[u8], at: &mut usize, n: usize) -> Value {
    Value::Map(
        (0..n)
            .map(|_| (unpack(data, at), unpack(data, at)))
            .collect(),
    )
}

/// serde_json `format_escaped_str`: '"', '\\' and C0 controls escaped (`\b \t \n \f \r`, else `\u00xx`).
fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// serde_json text of a value: `CompactFormatter`, or `PrettyFormatter` with a two-space indent.
fn render(v: &Value, pretty: bool, depth: usize, out: &mut String) {
    let line = |out: &mut String, d: usize| {
        if pretty {
            out.push('\n');
            out.push_str(&"  ".repeat(d));
        }
    };
    match v {
        Value::Nil => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Str(s) => quote(s, out),
        Value::Array(items) if items.is_empty() => out.push_str("[]"),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                render(item, pretty, depth + 1, out);
            }
            line(out, depth);
            out.push(']');
        }
        Value::Map(entries) if entries.is_empty() => out.push_str("{}"),
        Value::Map(entries) => {
            out.push('{');
            for (i, (k, item)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                // serde_json MapKeySerializer: strings as they are, integers quoted.
                match k {
                    Value::Str(s) => quote(s, out),
                    Value::Int(n) => out.push_str(&format!("\"{n}\"")),
                    _ => panic!("map key"),
                }
                out.push_str(if pretty { ": " } else { ":" });
                render(item, pretty, depth + 1, out);
            }
            line(out, depth);
            out.push('}');
        }
    }
}

fn json(msgpack: &[u8], pretty: bool) -> String {
    let mut at = 0;
    let value = unpack(msgpack, &mut at);
    assert_eq!(at, msgpack.len(), "trailing MessagePack bytes");
    let mut out = String::new();
    render(&value, pretty, 0, &mut out);
    out
}

fn vote<'a>(kind: &str, a: &'a [u8], b: &str, token: &str) -> Vote<'a> {
    let text = std::str::from_utf8(a).unwrap_or("");
    match kind {
        "D" => Vote::D(text),
        "Q" => Vote::Q(address(a), flag(b)),
        "C" => Vote::C(text, address(&hex(b))),
        "P" => Vote::P(text, flag(b)),
        "G" => Vote::G(text, flag(b)),
        "E" => {
            let rows = hex(b);
            Vote::E(EvmRebalance {
                token: token.parse().unwrap(),
                technical_staker: address(&rows[0..20]),
                treasury_staker: address(&rows[20..40]),
                treasury_evm_address: address(&rows[40..60]),
                evm_rebalance_contract: address(&rows[60..80]),
            })
        }
        other => panic!("vote {other}"),
    }
}

/// struct-map MessagePack rows of the rmp packet, keyed by (vote, a, b).
fn named_rows() -> BTreeMap<(&'static str, &'static str, &'static str), Vec<u8>> {
    RMP.lines()
        .skip(1)
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|r| r[1] == "1")
        .map(|r| ((r[0], r[2], r[3]), hex(r[4])))
        .collect()
}

#[test]
fn validator_l1_vote_matches_115_serde_json_serializers() {
    let named = named_rows();
    let mut counts = BTreeMap::new();
    for line in JSON.lines().skip(1) {
        let r: Vec<&str> = line.split('\t').collect();
        assert_eq!(r.len(), 5, "{line}");
        let (compact, pretty) = (hex(r[3]), hex(r[4]));
        let written = if r[0] == "O" {
            // O values: the #115 rmp bytes of the same (operation, case) decode to an O vote; encode() writes them back.
            let bytes = &named[&(r[0], r[1], r[2])];
            let action = NestedAction::decode(bytes).unwrap();
            assert!(matches!(action, NestedAction::ValidatorL1Vote(Vote::O(_))));
            action.encode(ContainerMode::Map).unwrap()
        } else {
            let a = if r[0] == "E" { Vec::new() } else { hex(r[1]) };
            let action = NestedAction::ValidatorL1Vote(vote(r[0], &a, r[2], r[1]));
            let bytes = action.encode(ContainerMode::Map).unwrap();
            if let Some(recorded) = named.get(&(r[0], r[1], r[2])) {
                assert_eq!(&bytes, recorded, "{} {}", r[0], r[1]);
            }
            bytes
        };
        assert_eq!(json(&written, false).as_bytes(), compact, "{} {} compact", r[0], r[1]);
        assert_eq!(json(&written, true).as_bytes(), pretty, "{} {} indented", r[0], r[1]);
        *counts.entry(r[0]).or_insert(0) += 1;
    }
    let want = [("C", 3), ("D", 13), ("E", 12), ("G", 3), ("O", 104), ("P", 3), ("Q", 4)];
    assert_eq!(counts, want.into_iter().collect());
}

#[test]
fn validator_l1_vote_json_vectors_reject_other_forms() {
    // E written with the struct-map flag clear (a 5-element array) is not what #115's JSON writers produce, and a
    // flipped address bit changes the text.
    let mut checked = 0;
    for line in JSON.lines().skip(1).filter(|l| l.starts_with("E\t")) {
        let r: Vec<&str> = line.split('\t').collect();
        let action = NestedAction::ValidatorL1Vote(vote("E", &[], r[2], r[1]));
        let array = action.encode(ContainerMode::Array).unwrap();
        assert_ne!(json(&array, false).as_bytes(), hex(r[3]));
        let mut rows = hex(r[2]);
        rows[0] ^= 1;
        let flipped = rows.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let other = NestedAction::ValidatorL1Vote(vote("E", &[], &flipped, r[1]));
        assert_ne!(json(&other.encode(ContainerMode::Map).unwrap(), false).as_bytes(), hex(r[3]));
        checked += 1;
    }
    assert_eq!(checked, 12);
}
