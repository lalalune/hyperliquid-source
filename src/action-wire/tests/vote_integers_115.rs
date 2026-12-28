//! Reader acceptance is checked separately from synthetic native writer inputs.
use action_wire::user::SignedBody;

const SOURCE: &str =
    include_str!("../../../research/work-items/RE-005-node115-global-votes/records.tsv");
const READ: &str =
    include_str!("../../../research/work-items/RE-010-i3912-vote-body-integers-115/reader.tsv");
const PROBES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-vote-body-integers-115/probes.tsv");

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn compare(input: &str, tag: &str, written: &str, named: &str) -> bool {
    let action = bytes(input);
    let frame = [vec![0], action.clone()].concat();
    let a = SignedBody::decode(&frame, true)
        .ok()
        .and_then(|b| b.named());
    let w = SignedBody::write(&action);
    match tag {
        "0xc0" => a.is_none() && w.is_none(),
        "0x1a2" => a == Some(bytes(named)) && w == Some(bytes(written)),
        _ => panic!("unexpected tag {tag}"),
    }
}

#[test]
fn both_modes_of_all_vote_writer_records() {
    assert_eq!(READ.lines().count(), SOURCE.lines().count());
    let mut wrong = Vec::new();
    let mut counts = [0; 3];
    for (source, read) in SOURCE.lines().zip(READ.lines()).skip(1) {
        let s: Vec<_> = source.split('\t').collect();
        let r: Vec<_> = read.split('\t').collect();
        assert_eq!(&s[..2], &r[..2]);
        let (written, named) = if r[3] == "=" {
            counts[0] += 1;
            assert_eq!(r[4], "=");
            (format!("00{}", s[2]), s[3])
        } else {
            counts[if r[2] == "0xc0" { 2 } else { 1 }] += 1;
            (r[3].to_string(), r[4])
        };
        for input in &s[2..=3] {
            if !compare(input, r[2], &written, named) {
                wrong.push((s[0], s[1]));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(counts, [546, 10, 16]);
}

#[test]
fn individual_integer_fields() {
    let mut wrong = Vec::new();
    let mut rejected = 0;
    for row in PROBES.lines().skip(1) {
        let r: Vec<_> = row.split('\t').collect();
        if !compare(r[2], r[3], r[4], r[5]) {
            wrong.push((r[0], r[1]));
        }
        rejected += usize::from(r[3] == "0xc0");
    }
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(rejected, 23);
}
