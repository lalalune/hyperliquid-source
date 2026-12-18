//! Node #115, issue 3920. Layout probe for the DEX branch of user admission.
#![forbid(unsafe_code)]
// Error layout adapted from RE-007-node115-dex-registry-name-guard/ext.rs (MIT).
// Unobserved variants model drop glue, alignment, size and the success niche.
#![allow(dead_code)]
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Missing = 0x19d,
    Restricted = 0x120,
    UnknownPdi = 0x156,
    NameTooLong(usize) = 0x158,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    V2(Vec<u64>, String) = 0x50,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    Last = 0x1a1,
}
use std::collections::{BTreeMap, VecDeque};
type Key = [u8; 20];
// Cell models aliasing for code generation. The second byte is opaque.
type Approval = (Option<bool>, std::cell::Cell<u8>);
pub enum Entries {
    Small(VecDeque<(Key, Approval)>),
    Large(BTreeMap<Key, Approval>),
}
#[repr(C)]
pub struct House {
    _a: [u8; 0x378],
    kind: i64,
    _b: [u8; 0x88],
    entries: Option<Entries>,
    _tail: std::cell::Cell<[u8; 0xe8]>,
}
#[inline(never)]
pub fn find(d: &VecDeque<(Key, Approval)>, key: &Key) -> Result<usize, usize> {
    d.binary_search_by(|x| x.0.cmp(key))
}
impl Entries {
    fn lookup(&self, key: &Key) -> Option<&Approval> {
        match self {
            Self::Small(d) => find(d, key).ok().and_then(|i| d.get(i)).map(|x| &x.1),
            Self::Large(m) => m.get(key),
        }
    }
}
#[inline(never)]
pub fn guard(key: &Key, pdi: usize, houses: &Vec<House>, reducing: bool) -> Result<bool, L1Error> {
    let h = houses.get(pdi).ok_or(L1Error::UnknownPdi).unwrap();
    if h.kind != i64::MIN {
        if let Some(entries) = &h.entries {
            let Some(a) = entries.lookup(key).and_then(|a| a.0) else {
                return Err(L1Error::Missing);
            };
            if !reducing && a {
                return Err(L1Error::Restricted);
            }
            return Ok(h.entries.is_none());
        }
    }
    Ok(true)
}
// A second consumer keeps the standard tree search out of line.
pub fn entry<'a>(m: &'a BTreeMap<Key, Approval>, k: &Key) -> Option<(&'a Key, &'a Approval)> {
    m.get_key_value(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn house(entries: Option<Entries>) -> House {
        House {
            _a: [0; 0x378],
            kind: 0,
            _b: [0; 0x88],
            entries,
            _tail: Cell::new([0; 0xe8]),
        }
    }

    #[test]
    fn layout_and_bypass() {
        assert_eq!(size_of::<House>(), 0x510);
        assert_eq!(std::mem::offset_of!(House, entries), 0x408);
        assert_eq!((size_of::<L1Error>(), align_of::<L1Error>()), (112, 16));
        let mut rows = vec![house(Some(Entries::Small(VecDeque::new()))), house(None)];
        assert!(guard(&[0; 20], 1, &rows, false).unwrap());
        rows[0].kind = i64::MIN;
        assert!(guard(&[0; 20], 0, &rows, false).unwrap());
    }

    #[test]
    fn both_representations() {
        for tree in [false, true] {
            let items = [None, Some(false), Some(true)]
                .into_iter()
                .enumerate()
                .map(|(i, v)| ([i as u8; 20], (v, Cell::new(7))));
            let entries = if tree {
                Entries::Large(items.collect())
            } else {
                Entries::Small(items.collect())
            };
            let rows = vec![house(Some(entries))];
            for reducing in [false, true] {
                for byte in [0, 3] {
                    assert!(matches!(
                        guard(&[byte; 20], 0, &rows, reducing),
                        Err(L1Error::Missing)
                    ));
                }
                assert!(!guard(&[1; 20], 0, &rows, reducing).unwrap());
            }
            assert!(matches!(
                guard(&[2; 20], 0, &rows, false),
                Err(L1Error::Restricted)
            ));
            assert!(!guard(&[2; 20], 0, &rows, true).unwrap());
        }
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn past_end() {
        let _ = guard(&[0; 20], 1, &vec![house(None)], true);
    }
}
