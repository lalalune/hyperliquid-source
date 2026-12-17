#[allow(dead_code)]
#[path = "../src/main.rs"]
mod entry;

use entry::{Bucket, OutcomeEntry, Qid, SettledOutcomeHistory};

#[test]
fn settled_pair_keeps_outer_fee_and_description_distinct() {
    assert_eq!(std::mem::offset_of!(OutcomeEntry, spec), 0);
    assert_eq!(std::mem::offset_of!(OutcomeEntry, fee), 0xa8);
    assert_eq!(std::mem::offset_of!(OutcomeEntry, description), 0x90);
    assert_eq!(std::mem::size_of::<Bucket<OutcomeEntry>>(), 0xc0);
    assert_eq!(std::mem::offset_of!(Bucket<OutcomeEntry>, key), 0xb8);

    let mut history = SettledOutcomeHistory::default();
    let mut value = OutcomeEntry {
        fee: -0.0,
        description: "outer\n\"".into(),
        ..Default::default()
    };
    value.spec.fee = 1.25;
    value.spec.description = "inner".into();
    history.sots.entries.push(Bucket {
        key: Qid(u64::MAX),
        hash: 17,
        value,
    });
    let json = serde_json::to_string_pretty(&history).unwrap();
    assert!(json.contains("      18446744073709551615,\n      {\n        \"o\": {"));
    assert!(json.contains("          \"d\": \"inner\","));
    assert!(json.contains(concat!(
        "          \"f\": 1.25\n        },\n",
        "        \"f\": -0.0,\n",
        "        \"d\": \"outer\\n\\\"\"\n      }"
    )));
}
