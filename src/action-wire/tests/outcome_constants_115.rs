//! #3912. The final field of the #115 UU record has three wire values.
use action_wire::user::{nested::global::GlobalVote, ContainerMode, NamedAction};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-outcome-constants-115/wire.tsv");

#[test]
fn uu_preserves_all_three_den_encodings() {
    let mut count = 0;
    for line in CASES.lines().skip(1) {
        let mut fields = line.split('\t');
        let case = fields.next().unwrap();
        let tag = fields.next().unwrap();
        let mut decoded = None;
        for mode in [ContainerMode::Array, ContainerMode::Map] {
            let hex = fields.next().unwrap();
            let mut bytes: Vec<_> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let vote = GlobalVote::decode(&bytes)
                .unwrap_or_else(|| panic!("UU case {case} den {tag} mode {mode:?}"));
            let GlobalVote::UU(payload) = &vote else {
                panic!("wrong selector");
            };
            assert_eq!(
                payload.den,
                match tag {
                    "0" => Some(false),
                    "1" => Some(true),
                    "2" => None,
                    _ => panic!("unknown tag"),
                }
            );
            assert_eq!(vote.encode(mode).unwrap(), bytes);
            if mode == ContainerMode::Map {
                assert_eq!(
                    NamedAction::parse(&bytes).unwrap().vote_global(),
                    Some(vote.selector())
                );
            }
            if let Some(expected) = &decoded {
                assert_eq!(expected, &vote.encode(ContainerMode::Map).unwrap());
            }
            decoded = Some(vote.encode(ContainerMode::Map).unwrap());
            bytes.pop();
            assert!(GlobalVote::decode(&bytes).is_none());
            for marker in [0, 1, 2, 0xc1] {
                bytes.push(marker);
                assert!(GlobalVote::decode(&bytes).is_none());
                bytes.pop();
            }
            count += 1;
        }
    }
    assert_eq!(count, 12);
}
