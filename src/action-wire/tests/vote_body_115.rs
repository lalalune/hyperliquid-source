//! #115 reader 0x38d96c0 followed by 0x36c5720 and 0x2bce570.
use action_wire::user::{nested::global::GlobalVote, SignedBody};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-vote-body-order-115/vectors.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn named(body: &[u8]) -> Option<Vec<u8>> {
    SignedBody::decode(body, true).ok()?.named()
}

#[test]
fn vote_reader_and_both_writers() {
    let mut counts = [0, 0];
    let mut misses = Vec::new();
    for line in CASES.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [path, case, input, tag, written, form] = fields[..] else {
            panic!()
        };
        let input = hex(input);
        let frame = [vec![0], input.clone()].concat();
        let ok = tag == "0x1a2";
        counts[usize::from(ok)] += 1;
        let expected = ok.then(|| hex(form));
        if named(&frame) != expected || SignedBody::write(&input) != ok.then(|| hex(written)) {
            misses.push((path, case));
        } else if ok {
            assert_eq!(named(&hex(written)), expected, "{path} {case}");
            assert_eq!(
                SignedBody::write(&hex(form)),
                Some(hex(written)),
                "{path} {case}"
            );
        }
        if path == "TT" && matches!(case, "two" | "empty" | "mixed" | "keyed") {
            assert!(GlobalVote::decode(&input).is_none());
        }
    }
    assert_eq!(counts, [90, 105]);
    assert!(misses.is_empty(), "{} mismatches {misses:?}", misses.len());
}
