//! RE-010 #3924: the arms this crate writes, against the #115 JSON writer
//! `0x59227c0` as emulated in RE-010-node115-order-cancel-replies. The `res`
//! object of an entry is the output of that writer.
use node115_replica_response_json::entry::{write_entry, ActionResult, Entry};
use std::collections::BTreeMap;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-order-cancel-replies/json-vectors.tsv"
);

fn res(result: ActionResult<'_>) -> String {
    let mut out = Vec::new();
    write_entry(&mut out, &Entry { user: None, result }).unwrap();
    let text = String::from_utf8(out).unwrap();
    let inner = text.strip_prefix(r#"{"user":null,"res":"#).unwrap();
    inner.strip_suffix('}').unwrap().to_owned()
}

#[test]
fn shared_arms_match_the_emulated_writer() {
    let vectors: BTreeMap<&str, &str> = VECTORS
        .lines()
        .skip(1)
        .map(|line| line.split_once('\t').unwrap())
        .collect();
    // All 128 ASCII bytes, then a 2-, a 3- and a 4-byte UTF-8 character.
    let mut ascii: String = (0u8..0x80).map(char::from).collect();
    ascii.push_str("\u{e9}\u{20ac}\u{1f600}");
    let cases = [
        ("error", ActionResult::Error("Referrer already set")),
        (
            "error_masked",
            ActionResult::Error("Unexpected error (code=356)"),
        ),
        (
            "error_escapes",
            ActionResult::Error("quote \" back \\ nl \n tab \t bell \u{7} del \u{7f} utf8 \u{e9}"),
        ),
        ("error_ascii", ActionResult::Error(&ascii)),
        ("error_empty", ActionResult::Error("")),
        ("default", ActionResult::Default),
        ("token", ActionResult::Token(u64::MAX)),
        ("spot", ActionResult::Spot(1 << 63)),
        ("validator_vote", ActionResult::ValidatorVote(true)),
        ("validator_vote_false", ActionResult::ValidatorVote(false)),
    ];
    for (name, result) in cases {
        assert_eq!(res(result), vectors[name], "{name}");
    }
    // Controls: escape styles of other writers, another value and another
    // label must not match.
    let written = res(ActionResult::Error(&ascii));
    for (from, to) in [
        (r"\u001f", r"\u001F"),
        ("/", r"\/"),
        (r"\b", r"\u0008"),
        ("\u{7f}", r"\u007f"),
        ("\u{e9}", concat!(r"\u", "00e9")),
    ] {
        assert_ne!(written.replace(from, to), vectors["error_ascii"], "{to}");
    }
    assert_ne!(res(ActionResult::Token(u64::MAX - 1)), vectors["token"]);
    assert_ne!(res(ActionResult::Spot(u64::MAX)), vectors["token"]);
}
