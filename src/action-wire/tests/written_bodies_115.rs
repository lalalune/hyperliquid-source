//! Bodies that #115 writes at 0x36c5720 and reads at 0x38d96c0, for the actions
//! of RE-010-i3912-written-action-bodies.
use action_wire::user::SignedBody;
use std::collections::BTreeMap;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-i3912-written-action-bodies/vectors.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn written_bodies_match_the_target() {
    let mut wrong = BTreeMap::<(&str, &str), Vec<&str>>::new();
    let mut counts = [0; 2];
    for line in VECTORS.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let [name, _, input, tag, written, form] = f[..] else {
            panic!("columns: {line}");
        };
        let mut fail = |what| wrong.entry((name, what)).or_default().push(input);
        let mut body = vec![0];
        body.extend(hex(input));
        let read = SignedBody::decode(&body, true).ok().and_then(|b| b.named());
        counts[usize::from(tag == "0x1a2")] += 1;
        if tag != "0x1a2" {
            if read.is_some() {
                fail("accepted");
            }
            continue;
        }
        let named = hex(if form == "=" { input } else { form });
        if form == "=" && read.as_ref() != Some(&named) {
            fail(if read.is_some() { "read" } else { "refused" });
        }
        let written = hex(written);
        if SignedBody::write(&named).as_ref() != Some(&written) {
            fail("write");
        }
        let again = SignedBody::decode(&written, true).unwrap().named();
        if again != Some(named) {
            fail("read back");
        }
    }
    for (key, rows) in &wrong {
        println!(
            "{key:?} {} {}",
            rows.len(),
            &rows[0][..rows[0].len().min(500)]
        );
    }
    assert!(wrong.is_empty());
    println!("{counts:?}");
}
