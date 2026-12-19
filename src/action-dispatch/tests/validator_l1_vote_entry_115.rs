//! RE-010 #3924. Arm 21 (validator_l1_vote) against the interpreted node #115 entry handler.
//!
//! Reads `research/work-items/RE-010-node115-validator-l1-vote-behaviour/cases.tsv`. Each row was derived by
//! interpreting the three router copies 0x285c300, 0x50a4f80 and 0x50a53b0 of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in `tools/x86_115.py`, with the
//! token name check 0x4308890 run as #115 code and the vote handler 0x2bef7b0 stubbed. The entry's own
//! outcomes (0x155, 0x158, 0xfb, or passing the vote on) must be the dispatcher's.
use action_dispatch::{
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    l1_vote::{token_name_valid, variant, NICHE_BASE},
    selection::{
        ActionView, Admission,
        DispatchError::{self, Rejected},
        HandlerArgs, HandlerContext, HandlerResult,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const USER: Address = [1; 20];
const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-validator-l1-vote-behaviour/cases.tsv");

fn unexpected(va: u64, _: &[u8]) -> Result<usize, DispatchError> {
    panic!("unexpected resolver {va:#x}")
}

struct Row<'a> {
    name: &'a str,
    variant: u8,
    text: Vec<u8>,
    reply: &'a str,
    error: &'a str,
    passed: &'a str,
}

fn parse(line: &str) -> Row<'_> {
    let c: Vec<&str> = line.split('\t').collect();
    assert_eq!(c.len(), 11, "{line}");
    let variant = "DQCPGOE".find(c[1]).unwrap() as u8;
    let text = match (c[2], c[3]) {
        ("-", _) => Vec::new(),
        (n, "-") => vec![b'x'; n.parse().unwrap()],
        (n, quoted) => {
            // unicode_escape of the latin-1 bytes: only \xNN escapes occur.
            let mut out = Vec::new();
            let mut s = if quoted == "\"\"" { "" } else { quoted };
            while !s.is_empty() {
                if let Some(rest) = s.strip_prefix("\\x") {
                    out.push(u8::from_str_radix(&rest[..2], 16).unwrap());
                    s = &rest[2..];
                } else {
                    out.push(s.as_bytes()[0]);
                    s = &s[1..];
                }
            }
            assert_eq!(out.len(), n.parse::<usize>().unwrap(), "{line}");
            out
        }
    };
    Row {
        name: c[0],
        variant,
        text,
        reply: c[6],
        error: c[7],
        passed: c[9],
    }
}

/// The tag word each row used: the niche word, or for O the dataful word named in the scenario.
fn word(row: &Row) -> u64 {
    match row.name {
        "O_word_0" => 0,
        "O_word_8000000000000000" => 0x8000_0000_0000_0000,
        "O_word_800000000000000c" => 0x8000_0000_0000_000c,
        "O_handler_error" => 3,
        _ => NICHE_BASE + u64::from(row.variant),
    }
}

fn vote(word: u64, text: &[u8]) -> Result<HandlerResult<()>, DispatchError> {
    let mut accounts = action_dispatch::accounts::AccountState::default();
    let overrides = BTreeMap::new();
    let restricted = BTreeSet::new();
    let selector = Default::default();
    let mut state = TradingState::default();
    let mut gate = Admission {
        overrides: Overrides::Tree(&overrides),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0, 0],
        },
        restricted: &restricted,
        selector: &selector,
        state: &mut state,
        accounts: &mut accounts,
    };
    let mut d = [0u8; 0xb8];
    d[..8].copy_from_slice(&(0x86u64 + 21).to_le_bytes());
    d[8..0x10].copy_from_slice(&word.to_le_bytes());
    d[0x10..0x18].copy_from_slice(&(text.len() as u64 + 3).to_le_bytes());
    d[0x20..0x28].copy_from_slice(&(text.len() as u64).to_le_bytes());
    d[0x28] = 1;
    let action = ActionView {
        strings: &[(0x10, text)],
        ..ActionView::inline(&d)
    };
    let context = HandlerContext::default();
    gate.handle(action, USER, &context, unexpected, |call| {
        assert!(
            matches!(call.arguments, HandlerArgs::Borrowed(b) if b.as_ptr() == d[8..].as_ptr())
        );
    })
}

#[test]
fn validator_l1_vote_arm_agrees_with_interpreted_entry_handler() {
    let mut lines = CASES.lines();
    assert!(lines.next().unwrap().starts_with("scenario\tvariant\t"));
    let mut rows = 0;
    for line in lines {
        let row = parse(line);
        let w = word(&row);
        assert_eq!(variant(w), row.variant, "{}", row.name);
        if row.variant == 2 {
            assert_eq!(
                token_name_valid(&row.text),
                row.error != "0xfb",
                "{}",
                row.name
            );
        }
        let got = vote(w, &row.text);
        match (row.reply, row.error) {
            ("error", "0x2c") => {
                // The stubbed vote handler failed: the entry itself passed the vote on.
                assert_ne!(row.passed, "-", "{}", row.name);
                assert_eq!(got, Ok(HandlerResult::Forwarded(())), "{}", row.name);
            }
            ("error", code) => {
                let code = u16::from_str_radix(code.trim_start_matches("0x"), 16).unwrap();
                assert_eq!(row.passed, "-", "{}", row.name);
                assert_eq!(got, Err(Rejected(code)), "{}", row.name);
            }
            (reply, "-") if reply.starts_with("accepted:") => {
                assert_eq!(got, Ok(HandlerResult::Forwarded(())), "{}", row.name);
            }
            other => panic!("{}: unexpected node reply {other:?}", row.name),
        }
        rows += 1;
    }
    assert_eq!(rows, 62);
}

#[test]
fn token_name_rule_edges() {
    for (name, ok) in [
        (&b""[..], false),
        (b"A", true),
        (b"9", false),
        (b"Z9", true),
        (b"ZZ9", true),
        (b"Z99", false),
        (b"ABCDEF", true),
        (b"ABCDE0", true),
        (b"ABCDEFG", false),
        (b"AbC", false),
    ] {
        assert_eq!(token_name_valid(name), ok, "{name:?}");
    }
}
