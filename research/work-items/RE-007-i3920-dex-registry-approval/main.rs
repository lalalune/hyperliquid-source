//! Node #115 user class at 0x4527670. The second value byte is opaque.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use support::Error;
#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;

type User = [u8; 20];
type Value = (Option<bool>, u8);

#[repr(C)]
pub struct House {
    prefix: [u64; 111],
    kind: i64,
    gap: [u64; 17],
    approvals: Option<Rows>,
    rest: [u64; 29],
}

pub enum Rows {
    Ring(VecDeque<(User, Value)>),
    Tree(BTreeMap<User, Value>),
}

impl Rows {
    #[inline(never)]
    fn find(rows: &VecDeque<(User, Value)>, user: &User) -> Result<usize, usize> {
        rows.binary_search_by(|(key, _)| key.cmp(user))
    }

    fn get(&self, user: &User) -> Option<&Value> {
        match self {
            Self::Tree(tree) => tree.get(user),
            Self::Ring(rows) => rows.get(Self::find(rows, user).ok()?).map(|(_, v)| v),
        }
    }
}

#[inline(never)]
pub fn check(
    user: &User,
    index: usize,
    houses: &Vec<House>,
    reducing: bool,
) -> Result<bool, Error> {
    let house = clearinghouses::get(houses, index);
    if house.kind == i64::MIN {
        return Ok(true);
    }
    let Some(rows) = &house.approvals else {
        return Ok(true);
    };
    let restricted = rows.get(user).and_then(|v| v.0).ok_or(Error::Required)?;
    if restricted && !reducing {
        return Err(Error::Rejected);
    }
    Ok(false)
}

fn house(kind: i64, approvals: Option<Rows>) -> House {
    House {
        prefix: [0; 111],
        kind,
        gap: [0; 17],
        approvals,
        rest: [0; 29],
    }
}

fn fixtures() -> Vec<House> {
    let entries = (1..=25).map(|key| {
        let flag = match key % 3 {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        };
        ([key; 20], (flag, 255 - key))
    });
    let mut ring = VecDeque::with_capacity(32);
    ring.extend(entries.clone());
    ring.drain(..16);
    ring.extend(entries.clone().take(16));
    ring.drain(..9);
    ring.extend(entries.clone().skip(16));
    assert!(!ring.as_slices().1.is_empty());
    let tree = entries.collect();
    vec![
        house(i64::MIN, Some(Rows::Tree(BTreeMap::new()))),
        house(1, None),
        house(0, Some(Rows::Ring(ring))),
        house(i64::MAX, Some(Rows::Tree(tree))),
        house(-1, Some(Rows::Tree(BTreeMap::new()))),
        house(i64::MIN + 1, Some(Rows::Ring(VecDeque::new()))),
    ]
}

fn main() {
    assert_eq!(std::mem::size_of::<House>(), 0x510);
    assert_eq!(std::mem::offset_of!(House, approvals), 0x408);
    assert_eq!(std::mem::size_of::<(User, Value)>(), 22);
    let houses = fixtures();
    std::hint::black_box(check as fn(&User, usize, &Vec<House>, bool) -> Result<bool, Error>);
    for index in 0..houses.len() {
        for key in 0..=26 {
            for reducing in [false, true] {
                let (tag, class) = match check(&[key; 20], index, &houses, reducing) {
                    Ok(value) => (0x1a2, value as u8),
                    Err(Error::Required) => (0x19d, 2),
                    Err(Error::Rejected) => (0x120, 2),
                    Err(other) => panic!("{other:?}"),
                };
                println!("{index} {key} {} {tag} {class}", reducing as u8);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[should_panic(expected = "NoDex")]
    fn index_at_len() {
        let houses = fixtures();
        let _ = check(&[0; 20], houses.len(), &houses, true);
    }
    #[test]
    fn both_storage_modes() {
        let houses = fixtures();
        for index in [2, 3] {
            for key in [0, 3, 24, 26] {
                assert!(matches!(
                    check(&[key; 20], index, &houses, true),
                    Err(Error::Required)
                ));
            }
            assert!(matches!(
                check(&[2; 20], index, &houses, false),
                Err(Error::Rejected)
            ));
            assert!(!check(&[2; 20], index, &houses, true).unwrap());
            assert!(!check(&[25; 20], index, &houses, false).unwrap());
        }
    }
}
