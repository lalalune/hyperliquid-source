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
pub struct Amount(pub u64);
#[derive(Serialize)]
pub struct EpochDelegation {
    pub c: Amount,
    pub m: Amount,
    pub e: Amount,
}
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum L1MapIterInner<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct L1MapIter<'a, K, V>(L1MapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1MapIterInner::Large(it) => it.next(),
            L1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1MapIterInner::Large(it) => it.size_hint(),
            L1MapIterInner::Small(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for L1MapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            L1MapIterInner::Large(it) => it.len(),
            L1MapIterInner::Small(it) => it.len(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        let inner = match self {
            L1Map::Large(m) => L1MapIterInner::Large(m.iter()),
            L1Map::Small(d) => L1MapIterInner::Small(d.iter()),
        };
        L1MapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize)]
pub struct ValidatorState {
    #[cfg_attr(feature = "counterexample", serde(rename = "total_Delegated"))]
    pub total_delegated: Amount,
    pub delegator_to_epoch_delegation: L1Map<Hex, EpochDelegation>,
}

pub fn state(v: &ValidatorState, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
#[derive(Serialize)]
pub struct EpochValidator {
    #[cfg_attr(feature = "counterexample", serde(rename = "Delegations"))]
    pub delegations: L1Map<Hex, Amount>,
    pub hot_user: Address,
    pub cold_user: Address,
}

pub fn validator(v: &EpochValidator, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

#[cfg(all(test, not(feature = "counterexample")))]
mod tests {
    use super::*;
    fn address(byte: u8) -> Vec<u8> {
        let mut bytes = vec![0xd9, 42];
        bytes.extend(format!("0x{}", format!("{byte:02x}").repeat(20)).bytes());
        bytes
    }
    #[test]
    fn epoch_rows_and_distinct_users() {
        for delegations in [
            L1Map::Small(VecDeque::from([(Hex([0; 20]), Amount(128))])),
            L1Map::Large(BTreeMap::from([(Hex([0; 20]), Amount(128))])),
        ] {
            let v = EpochValidator {
                delegations,
                hot_user: Address(Hex([1; 20])),
                cold_user: Address(Hex([2; 20])),
            };
            let mut out = Vec::new();
            validator(&v, &mut Writer::new(&mut out)).unwrap();
            let mut expected = vec![0x93, 0x91, 0x92];
            expected.extend(address(0));
            expected.extend([0xcc, 128]);
            expected.extend(address(1));
            expected.extend(address(2));
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn empty_and_wrapped_delegations() {
        let mut v = ValidatorState {
            total_delegated: Amount(0),
            delegator_to_epoch_delegation: L1Map::Large(BTreeMap::new()),
        };
        let mut out = Vec::new();
        state(&v, &mut Writer::new(&mut out)).unwrap();
        assert_eq!(out, [0x92, 0, 0x90]);
        let row = |b| {
            (
                Hex([b; 20]),
                EpochDelegation {
                    c: Amount(1),
                    m: Amount(0),
                    e: Amount(256),
                },
            )
        };
        let mut rows = VecDeque::with_capacity(2);
        rows.push_back(row(1));
        rows.push_front(row(0));
        assert_eq!(rows.as_slices().1.len(), 1);
        v.delegator_to_epoch_delegation = L1Map::Small(rows);
        v.total_delegated = Amount(2);
        out.clear();
        state(&v, &mut Writer::new(&mut out)).unwrap();
        let mut expected = vec![0x92, 2, 0x92];
        for b in 0..=1 {
            expected.push(0x92);
            expected.extend(address(b));
            expected.extend([0x93, 1, 0, 0xcd, 1, 0]);
        }
        assert_eq!(out, expected);
    }
}

pub struct Validator(pub [u8; 32]);
impl Serialize for Validator {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 66];
        s.serialize_str(staking_hex::encode(&mut buf, &self.0, false))
    }
}
#[derive(Serialize)]
pub struct EpochState {
    #[cfg_attr(feature = "counterexample", serde(rename = "Validator_states"))]
    pub validator_states: L1Map<Validator, EpochValidator>,
    pub start_time: chrono::NaiveDateTime,
}

pub fn epoch(v: &EpochState, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn epoch_timestamp_and_nested_row() {
    let v = EpochState {
        validator_states: L1Map::Small(VecDeque::from([(
            Validator([0xab; 32]),
            EpochValidator {
                delegations: L1Map::Small(VecDeque::new()),
                hot_user: Address(Hex([1; 20])),
                cold_user: Address(Hex([2; 20])),
            },
        )])),
        start_time: chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_milli_opt(23, 59, 59, 123)
            .unwrap(),
    };
    let mut out = Vec::new();
    epoch(&v, &mut Writer::new(&mut out)).unwrap();
    let mut expected = vec![0x92, 0x91, 0x92, 0xd9, 66];
    expected.extend(format!("0x{}", "ab".repeat(32)).bytes());
    expected.extend([0x93, 0x90]);
    for pair in ["01", "02"] {
        expected.extend([0xd9, 42]);
        expected.extend(format!("0x{}", pair.repeat(20)).bytes());
    }
    expected.push(0xb7);
    expected.extend(b"2024-02-29T23:59:59.123");
    assert_eq!(out, expected);
}
