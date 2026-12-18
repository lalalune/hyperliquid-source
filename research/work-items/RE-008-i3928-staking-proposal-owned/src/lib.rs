
use serde::{Serialize, Serializer, ser::SerializeStruct};
use staking_rows::{Hex, Vote};
use staking_validator_rmp::L1Map;

type Writer = rmp_serde::Serializer<Vec<u8>>;
type Fields<'s> = <&'s mut Writer as Serializer>::SerializeStruct;
type Result = std::result::Result<(), rmp_serde::encode::Error>;

#[derive(Serialize)]
pub struct Time(pub chrono::NaiveDateTime);

#[derive(Serialize)]
#[cfg(not(feature = "external-weight"))]
pub struct VoteWeight(pub u64);
#[cfg(feature = "external-weight")]
use staking_rows::VoteWeight;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum Category {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}

pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: Time,
    pub votes: L1Map<Hex, Vote>,
    pub proposer: Hex,
    pub quorum: VoteWeight,
    pub category: Category,
}

#[inline(never)]
fn category(fields: &mut Fields, v: &Category) -> Result {
    fields.serialize_field("category", v)
}

#[inline(never)]
fn quorum(fields: &mut Fields, v: &VoteWeight) -> Result {
    fields.serialize_field("quorum", v)
}

#[unsafe(no_mangle)]
pub fn proposal(v: &Proposal, s: &mut Writer) -> Result {
    let mut fields = s.serialize_struct("Proposal", 7)?;
    let key = if cfg!(feature = "counterexample") {
        "Title"
    } else {
        "title"
    };
    fields.serialize_field(key, &v.title)?;
    fields.serialize_field("description", &v.description)?;
    fields.serialize_field("end", &v.end)?;
    fields.serialize_field("votes", &v.votes)?;
    fields.serialize_field("proposer", &v.proposer)?;
    quorum(&mut fields, &v.quorum)?;
    category(&mut fields, &v.category)?;
    fields.end()
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn category_order_and_fields() {
    use std::collections::VecDeque;
    for (kind, label) in [
        (Category::Accelerated, "accelerated"),
        (Category::Constitutional, "constitutional"),
        (Category::Ecosystem, "ecosystem"),
        (Category::Electoral, "electoral"),
    ] {
        let v = Proposal {
            title: "x".into(),
            description: "".into(),
            end: Time(
                chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
                    .unwrap()
                    .and_hms_opt(1, 2, 3)
                    .unwrap(),
            ),
            votes: L1Map::Small(VecDeque::new()),
            proposer: Hex([0xab; 20]),
            quorum: VoteWeight(256),
            category: kind,
        };
        let mut writer = Writer::new(Vec::new());
        proposal(&v, &mut writer).unwrap();
        let out = writer.into_inner();
        let mut want = b"\x97\xa1x\xa0\xb32024-02-29T01:02:03\x90\xd9\x2a0x".to_vec();
        want.extend("ab".repeat(20).bytes());
        want.extend([0xcd, 1, 0, 0xa0 + label.len() as u8]);
        want.extend(label.bytes());
        assert_eq!(out, want);
    }
}
