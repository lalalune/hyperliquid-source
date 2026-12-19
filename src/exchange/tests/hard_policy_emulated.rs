//! Replays RE-009-i3923-hard-policy-vote-115: each row of `oracle.tsv` is one word-113 vote
//! that tools/x86_115.py ran through the #115 handler `0x538cd30` from entry to return (the
//! handlers `0x28cd7a0` and `0x5397b50` gave the same rows), with the setter call recorded.

use action_wire::user::nested::global::{UpperXx, XxName};
use exchange::hard_policy::{clamp, hard_policy, HardPolicyError, FRACTION_CAP, MAX_TEXT_LEN};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-i3923-hard-policy-vote-115/oracle.tsv");

fn name(text: &str) -> XxName {
    match text {
        "d" => XxName::D,
        "v" => XxName::V,
        "l" => XxName::L,
        "a" => XxName::A,
        other => panic!("unknown tracker name {other}"),
    }
}

fn bits(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

#[test]
fn hard_policy_matches_all_115_rows() {
    let mut lines = ORACLE.lines();
    assert_eq!(
        lines.next(),
        Some("n\tq\ti\tstatus\tdetail\tselector\tfraction\tsecond")
    );
    let (mut rows, mut accepted) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let action = UpperXx {
            n: name(f[0]),
            q: f[1],
            i: f[2],
        };
        let status = u16::from_str_radix(f[3], 16).unwrap();
        match hard_policy(&action) {
            Ok(got) => {
                assert_eq!(status, 0x1a2, "{line}");
                assert_eq!(got.tracker, name(f[5]), "{line}");
                assert_eq!(got.selector(), "dvla".find(f[5]).unwrap() as u8, "{line}");
                assert_eq!(got.fraction.to_bits(), bits(f[6]), "{line}");
                assert_eq!(got.second.to_bits(), bits(f[7]), "{line}");
                accepted += 1;
            }
            Err(error) => {
                assert_eq!(error.status(), status, "{line}");
                match error {
                    HardPolicyError::TooLong(len) => assert_eq!(len.to_string(), f[4], "{line}"),
                    HardPolicyError::Text(_) => assert_eq!(f[4], "-", "{line}"),
                }
            }
        }
        rows += 1;
    }
    assert_eq!((rows, accepted), (101, 65));
}

#[test]
fn bounds_and_precedence() {
    let long = "1".repeat(MAX_TEXT_LEN + 1);
    let at_limit = format!("0.5{}", "0".repeat(MAX_TEXT_LEN - 3));
    let vote = |q, i| hard_policy(&UpperXx { n: XxName::L, q, i });
    assert_eq!(vote(&long, "1"), Err(HardPolicyError::TooLong(101)));
    assert_eq!(vote("abc", &long), Err(HardPolicyError::Text(0xb0)));
    assert_eq!(vote("0.3", &long), Err(HardPolicyError::TooLong(101)));
    let ok = vote(&at_limit, "2").unwrap();
    assert_eq!((ok.fraction, ok.second, ok.selector()), (0.5, 2.0, 2));
    assert_eq!(vote("5", "-5").unwrap().fraction, FRACTION_CAP);
    assert_eq!(clamp(f64::NAN, f64::INFINITY), (1.0, 1.0));
    assert_eq!(clamp(-0.0, 0.0).0.to_bits(), (-0.0f64).to_bits());
}
