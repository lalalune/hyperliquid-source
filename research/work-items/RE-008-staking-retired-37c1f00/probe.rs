//! RE-008 #3928, node #115 retirement owner search.
use std::collections::{BTreeSet, btree_map, vec_deque};
type Address = [u8; 20];
#[repr(C)]
pub struct Retired {
    sequence: u64,
    owner: Address,
}

pub enum Rows<'a> {
    Ring(vec_deque::Iter<'a, (Address, Retired)>),
    Tree(btree_map::Iter<'a, Address, Retired>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Address, &'a Retired);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|row| (&row.0, &row.1)),
            Self::Tree(rows) => rows.next(),
        }
    }
}

#[unsafe(no_mangle)]
pub fn conflict(
    rows: &mut Rows<'_>,
    protected: &&BTreeSet<Address>,
    actor: &Address,
) -> Option<Address> {
    let protected = *protected;
    rows.map(|(_, entry)| entry.owner)
        .find(move |owner| protected.contains(owner) && owner != actor)
}

// Keep the standard iterator step addressable in the same codegen unit.
#[unsafe(no_mangle)]
pub fn tree_step<'a>()
-> fn(&mut btree_map::Iter<'a, Address, Retired>) -> Option<(&'a Address, &'a Retired)> {
    btree_map::Iter::next
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn key(n: u8) -> Address {
        let mut k = [0; 20];
        k[19] = n;
        k
    }

    fn record(n: u8) -> Retired {
        Retired {
            sequence: u64::MAX,
            owner: key(n),
        }
    }

    #[test]
    fn offsets_and_empty() {
        assert_eq!(std::mem::size_of::<Retired>(), 32);
        assert_eq!(std::mem::offset_of!(Retired, owner), 8);
        type Row = (Address, Retired);
        assert_eq!(std::mem::size_of::<Row>(), 56);
        assert_eq!(std::mem::offset_of!(Row, 1), 24);
        assert_eq!(
            conflict(
                &mut Rows::Ring(VecDeque::new().iter()),
                &&BTreeSet::new(),
                &key(1)
            ),
            None
        );
    }

    #[test]
    fn wrapped_values_only() {
        let mut ring = VecDeque::with_capacity(4);
        ring.extend([
            (key(0), record(7)),
            (key(1), record(7)),
            (key(2), record(5)),
            (key(3), record(8)),
        ]);
        ring.pop_front();
        ring.push_back((key(4), record(9)));
        assert_eq!(ring.as_slices().1.len(), 1);
        let set = BTreeSet::from([key(1), key(5), key(9)]);
        assert_eq!(
            conflict(&mut Rows::Ring(ring.iter()), &&set, &key(5)),
            Some(key(9))
        );
        assert_eq!(
            conflict(&mut Rows::Ring(ring.iter()), &&set, &key(9)),
            Some(key(5))
        );
        assert_eq!(
            conflict(
                &mut Rows::Ring(ring.iter()),
                &&BTreeSet::from([key(1)]),
                &key(5)
            ),
            None
        );
    }

    #[test]
    fn tree_continuation() {
        let map: BTreeMap<_, _> = (0..100).map(|i| (key(i), record(199 - i))).collect();
        let mut rows = Rows::Tree(map.iter());
        let set: BTreeSet<_> = (100..150).map(key).collect();
        assert_eq!(conflict(&mut rows, &&set, &key(149)), Some(key(148)));
        assert_eq!(conflict(&mut rows, &&set, &key(149)), Some(key(147)));
        assert_eq!(conflict(&mut rows, &&BTreeSet::new(), &key(149)), None);
        assert!(rows.next().is_none());
    }
}
