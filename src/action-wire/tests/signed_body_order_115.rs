//! Maps and sets that #115 sorts when it reads an action body at 0x38d96c0,
//! with the vectors of RE-010-i3912-signed-body-order.
use action_wire::user::SignedBody;
use std::collections::BTreeMap;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-i3912-signed-body-order/vectors.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn unsorted_bodies_match_the_target() {
    let mut wrong = BTreeMap::<_, usize>::new();
    let (mut accepted, mut refused, mut moved) = (0, 0, 0);
    for line in VECTORS.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let [name, path, change, input, tag, form] = f[..] else {
            panic!("columns: {line}");
        };
        let body = [vec![0], hex(input)].concat();
        let read = SignedBody::decode(&body, true).ok().and_then(|b| b.named());
        let want = (tag == "0x1a2").then(|| hex(form));
        match &want {
            Some(form) => {
                accepted += 1;
                moved += usize::from(form[..] != body[1..]);
            }
            None => refused += 1,
        }
        if read != want {
            let what = if read.is_none() { "refused" } else { "differs" };
            *wrong.entry((name, path, change, what)).or_default() += 1;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    println!("{accepted} accepted, {moved} of them reordered, {refused} refused");
    assert!(moved > 100 && refused > 30);
}
