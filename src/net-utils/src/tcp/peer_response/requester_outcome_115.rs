//! RE-012 #3911: compare `requester_result` and `requester_record` with the
//! 10 runs of the #115 requester future 0x5a79730 after its select
//! (tools/x86_115.py).
//!
//! Vectors: research/work-items/RE-012-i3911-requester-outcome/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! `no_peer` is the empty selection, `response:N` a first response with N
//! converted payloads, and `error:T` a select error with consensus tag T.
//! Tags 0x11, 0x13 and 0x14 are the `PeerReply` errors. Tags 0x10 and 0x20
//! are other variants of the same enum, which `ask_peer` does not return.
//! For them the test only checks that #115 treats them like the others.
use super::*;
use std::path::PathBuf;

const VECTORS: &str = "../../research/work-items/RE-012-i3911-requester-outcome/vectors.tsv";

fn items(n: usize) -> Vec<VerifiedPayload<usize, ()>> {
    (0..n)
        .map(|i| VerifiedPayload {
            payload: i,
            txs: vec![],
            hash: [i as u8 + 1; 32],
        })
        .collect()
}

fn reply(tag: &str) -> Option<PeerReply<VerifiedPayload<usize, ()>>> {
    match tag {
        "0x11" => Some(PeerReply::Undecoded),
        "0x13" => Some(PeerReply::Error("RPC request error: x".to_owned())),
        "0x14" => Some(PeerReply::Unconverted),
        _ => None,
    }
}

#[test]
fn requester_outcome_matches_the_115_future() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let text = std::fs::read_to_string(path).expect("vectors");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("case\tentry\tinput\tresult_tag\trecord_flag\trecord_word\trecord_last\tfrees\tmessage")
    );
    let (mut compared, mut other_tags) = (0, 0);
    for line in lines {
        let row: Vec<&str> = line.split('\t').collect();
        let (name, input, tag, flag, word, last, message) =
            (row[0], row[2], row[3], row[4], row[5], row[6], row[8]);
        let selected = if input == "no_peer" {
            None
        } else if let Some(n) = input.strip_prefix("response:") {
            Some(Ok((items(n.parse().expect("len")), ())))
        } else {
            let t = input.strip_prefix("error:").expect("input");
            match reply(t) {
                Some(error) => Some(Err(error)),
                None => {
                    assert_eq!((tag, flag, word), ("0x12", "2", "&result"), "case {name}");
                    other_tags += 1;
                    continue;
                }
            }
        };
        let result = requester_result(selected);
        let record = requester_record(&result);
        match tag {
            "0x2e" => {
                let len: usize = word.parse().expect("len");
                assert_eq!(result.as_ref().map(Vec::len), Ok(len), "case {name}");
                assert_eq!(message, format!("vec:{len}"), "case {name}");
                let want = match last {
                    "-" => {
                        assert_eq!(flag, "0", "case {name}");
                        None
                    }
                    item => {
                        assert_eq!(flag, "1", "case {name}");
                        let i: u8 = item.strip_prefix("item").expect("item").parse().expect("index");
                        Some([i + 1; 32])
                    }
                };
                assert_eq!(
                    record,
                    RequesterRecord::Response {
                        len,
                        last: want.as_ref()
                    },
                    "case {name}"
                );
            }
            "0x12" => {
                assert_eq!((flag, word, last), ("2", "&result", "-"), "case {name}");
                assert_eq!(message, "0x8000000000000003", "case {name}");
                assert_eq!(result.as_ref().err(), Some(&NoPeerResponse), "case {name}");
                assert_eq!(record, RequesterRecord::NoPeerResponse, "case {name}");
            }
            other => panic!("case {name}: tag {other}"),
        }
        compared += 1;
    }
    assert_eq!((compared, other_tags), (8, 2));
}
