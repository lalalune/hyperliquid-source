//! Offline typed-projection probe. Only the two encoded forms are consumed
//! from the existing records. All other values are local synthetic inputs.
use action_wire::user::nested::global::GlobalVote;
use std::fmt::Write;
use voteexec::{from_words, project, route, Effect, Inputs, Layout, Stop, Transition};

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn encode(t: Transition) -> String {
    let mut out = match t.result {
        Ok(()) => "ok".to_string(),
        Err(Stop::Rejected(status, None)) => format!("err{status:x}"),
        Err(Stop::Rejected(status, Some(value))) => format!("err{status:x}={value}"),
        Err(Stop::MissingRow(at)) => format!("missing@{at:x}"),
        Err(Stop::DivideByZero) => "div0".to_string(),
        Err(Stop::Delegate(_)) => "external".to_string(),
    };
    for e in t.effects {
        use Effect::*;
        match e {
            Byte(at, v) => write!(out, ",b{at:x}={v}"),
            Word(at, v) => write!(out, ",w{at:x}={v}"),
            Clear16(at) => write!(out, ",z{at:x}"),
            Rows {
                pointer,
                count,
                stride,
                offset,
                value,
            } => write!(
                out,
                ",rows@{pointer:x}/{count:x}/{stride:x}/{offset:x}={}",
                u8::from(value)
            ),
            LookupZero(at) => write!(out, ",lookup@{at:x}"),
            RowByte(at, v) => write!(out, ",rowb{at:x}={v}"),
            RowWord(at, v) => write!(out, ",roww{at:x}={v}"),
            AddressMember {
                at,
                address,
                insert,
            } => write!(out, ",member@{at:x}={}:{}", u8::from(insert), hex(&address)),
            Ipv4Member {
                at,
                address,
                insert,
            } => write!(out, ",ip@{at:x}={}:{}", u8::from(insert), hex(&address)),
            PairMember {
                at,
                key,
                amount,
                insert,
            } => write!(out, ",pair@{at:x}={}:{key}:{amount}", u8::from(insert)),
            AddressCall(at, address) => write!(out, ",address@{at:x}={}", hex(&address)),
            Retain(at, source) => write!(out, ",retain@{at:x}/{source:x}"),
            Contains(at, address) => write!(out, ",contains@{at:x}={}", hex(&address)),
            ClearMap(at) => write!(out, ",clear@{at:x}"),
            RemoveVote(at) => write!(out, ",remove@{at:x}"),
            Sweep(index) => write!(out, ",sweep{index}"),
            PerpWord(at, v) => write!(out, ",perp{at:x}={v}"),
            Force => write!(out, ",force"),
            OverflowEvent(n) => write!(out, ",event{n}"),
            ResetOverflow => write!(out, ",reset"),
            ResetVotes(at) => write!(out, ",reset@{at:x}"),
            ClockBucket { at, interval_ms } => write!(out, ",clock@{at:x}={interval_ms}"),
            Preset(word) => write!(out, ",preset{word}"),
        }
        .unwrap();
    }
    out
}

fn main() {
    const RECORDS: &str = include_str!("../RE-005-node115-global-votes/records.tsv");
    for line in RECORDS.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let word: u64 = fields[0].parse().unwrap();
        let case: u64 = fields[1].parse().unwrap();
        let compact = decode(fields[2]);
        let named = decode(fields[3]);
        let vote = GlobalVote::decode(&compact).unwrap();
        assert_eq!(Some(&vote), GlobalVote::decode(&named).as_ref());
        let chosen = route(&vote);
        let raw = match word {
            95 if case == 0 || case == 3 => 0,
            95 => (1 << 63) + case,
            124 | 126 => case % 4,
            _ => 0,
        };
        assert_eq!(Some(chosen), from_words(word, raw));
        let input = Inputs {
            chain: if case.is_multiple_of(2) { 3 } else { 1 },
            tokens: &["HYPE", "other"],
            upper_x: 1,
            clearinghouses: 1,
            perp_dexes: 1,
            upper_q: Some(0),
            special: (!case.is_multiple_of(2)).then_some(0),
            ..Inputs::default()
        };
        let left = encode(project(&vote, Layout::Compact, &input));
        let wide = encode(project(&vote, Layout::Wide, &input));
        println!(
            "{word}\t{case}\t{}\t{}\t{left}\t{wide}",
            chosen.outer,
            chosen.inner.map_or(-1, i16::from)
        );
    }
}
