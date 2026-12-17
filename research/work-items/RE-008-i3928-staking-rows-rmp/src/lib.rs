#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
type Writer<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Hex(pub [u8; 20]);
impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 42];
        serializer.serialize_str(staking_hex::encode(&mut buf, &self.0, false))
    }
}
#[derive(Serialize)]
pub struct Address(pub Hex);
#[derive(Serialize)]
pub struct Wei(pub u64);
#[derive(Serialize)]
pub struct Withdrawal {
    #[cfg_attr(feature = "counterexample", serde(rename = "User"))]
    pub user: Address,
    pub wei: Wei,
}
#[derive(Serialize)]
pub struct TotalWithdrawal {
    pub wei: Wei,
    #[cfg_attr(feature = "counterexample", serde(rename = "N"))]
    pub n: usize,
}

pub fn withdrawal(v: &Withdrawal, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
pub fn total(v: &TotalWithdrawal, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
#[derive(Serialize)]
pub struct Stake {
    #[cfg_attr(feature = "counterexample", serde(rename = "E"))]
    pub e: Wei,
    pub t: Wei,
}
pub fn stake(v: &Stake, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

#[cfg(all(test, not(feature = "counterexample")))]
mod tests {
    use super::*;

    fn check<T: Serialize>(
        value: T,
        write: fn(&T, &mut Writer) -> Result<(), rmp_serde::encode::Error>,
        fields: &[(&str, &[u8])],
    ) {
        let mut compact = Vec::new();
        write(&value, &mut Writer::new(&mut compact)).unwrap();
        let mut array = vec![0x92];
        let mut map = vec![0x82];
        for &(key, payload) in fields {
            array.extend_from_slice(payload);
            map.push(0xa0 + key.len() as u8);
            map.extend_from_slice(key.as_bytes());
            map.extend_from_slice(payload);
        }
        assert_eq!(compact, array);
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), map);
    }

    #[test]
    fn address_precedes_amount() {
        let mut user = vec![0xd9, 42];
        user.extend(b"0x00ab00ab00ab00ab00ab00ab00ab00ab00ab00ab");
        check(
            Withdrawal {
                user: Address(Hex([0, 0xab].repeat(10).try_into().unwrap())),
                wei: Wei(128),
            },
            withdrawal,
            &[("user", &user), ("wei", &[0xcc, 128])],
        );
    }

    #[test]
    fn distinct_count_and_amount() {
        check(
            TotalWithdrawal {
                wei: Wei(0),
                n: usize::MAX,
            },
            total,
            &[
                ("wei", &[0]),
                ("n", &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
            ],
        );
    }

    #[test]
    fn stake_word_order() {
        check(
            Stake {
                e: Wei(127),
                t: Wei(256),
            },
            stake,
            &[("e", &[127]), ("t", &[0xcd, 1, 0])],
        );
    }
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}
#[derive(Serialize)]
pub struct VoteWeight(pub u64);
#[derive(Serialize)]
pub struct Vote {
    #[cfg_attr(feature = "counterexample", serde(rename = "Choice"))]
    pub choice: VoteChoice,
    pub weight: VoteWeight,
}
pub fn vote(v: &Vote, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

use serde::ser::SerializeStruct;
type Fields<'s, 'w> = <&'s mut Writer<'w> as Serializer>::SerializeStruct;
#[inline(never)]
fn quorum(fields: &mut Fields, weight: &VoteWeight) -> Result<(), rmp_serde::encode::Error> {
    let key = if cfg!(feature = "counterexample") {
        "Quorum"
    } else {
        "quorum"
    };
    fields.serialize_field(key, weight)
}
pub fn quorum_field(
    fields: &mut Fields,
    weight: &VoteWeight,
) -> Result<(), rmp_serde::encode::Error> {
    quorum(fields, weight)
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn three_vote_choices() {
    for (choice, label) in [
        (VoteChoice::Yes, "yes"),
        (VoteChoice::No, "no"),
        (VoteChoice::Abstain, "abstain"),
    ] {
        let v = Vote {
            choice,
            weight: VoteWeight(65536),
        };
        let mut compact = Vec::new();
        vote(&v, &mut Writer::new(&mut compact)).unwrap();
        let mut expected = vec![0x92, 0xa0 + label.len() as u8];
        expected.extend(label.as_bytes());
        expected.extend([0xce, 0, 1, 0, 0]);
        assert_eq!(compact, expected);
        let mut named = b"\x82\xa6choice".to_vec();
        named.extend_from_slice(&expected[1..2 + label.len()]);
        named.extend(b"\xa6weight");
        named.extend_from_slice(&expected[2 + label.len()..]);
        assert_eq!(rmp_serde::to_vec_named(&v).unwrap(), named);
    }
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn isolated_quorum_field() {
    let mut compact = Vec::new();
    let mut s = Writer::new(&mut compact);
    let mut fields = s.serialize_struct("Proposal", 1).unwrap();
    quorum_field(&mut fields, &VoteWeight(255)).unwrap();
    fields.end().unwrap();
    assert_eq!(compact, [0x91, 0xcc, 255]);
}
use staking_validator_rmp::L1Map;
#[cfg(not(feature = "counterexample"))]
type Voter = Hex;
#[cfg(feature = "counterexample")]
type Voter = staking_validator_rmp::Validator;
pub fn votes(v: &L1Map<Voter, Vote>, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn vote_sequence() {
    use std::collections::{BTreeMap, VecDeque};
    let row = || {
        (
            Hex([0xab; 20]),
            Vote {
                choice: VoteChoice::No,
                weight: VoteWeight(0),
            },
        )
    };
    assert_eq!(std::mem::size_of::<(Hex, Vote)>(), 40);
    for values in [
        L1Map::Large(BTreeMap::from([row()])),
        L1Map::Small(VecDeque::from([row()])),
    ] {
        let mut bytes = Vec::new();
        votes(&values, &mut Writer::new(&mut bytes)).unwrap();
        let mut expected = vec![0x91, 0x92, 0xd9, 42];
        expected.extend(format!("0x{}", "ab".repeat(20)).bytes());
        expected.extend(b"\x92\xa2no\x00");
        assert_eq!(bytes, expected);
    }
}
