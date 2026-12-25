//! Rows of user summaries, computed in parallel and handed over as a linked list of vectors.
use std::collections::LinkedList;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

/// 144-byte row with a text (see 0x5b431e0 in the packet address-collections).
pub struct Item {
    pub text: String,
    pub rest: [u64; 15],
}

/// 112-byte summary of one user. Field names are placeholders.
pub struct Summary {
    pub numbers: [f64; 10],
    pub items: Vec<Item>,
    pub at: u64,
}
const _: () = assert!(size_of::<Item>() == 144 && size_of::<Summary>() == 112);

/// The loops take any iterator, so that `Flatten::next` stays a function of its own.
fn each(rows: impl Iterator<Item = (Address, Summary)>, found: &mut dyn FnMut(Address, Summary)) {
    for (user, value) in rows {
        found(user, value);
    }
}
fn items(rows: impl Iterator<Item = (Address, Summary)>, user: Address) -> usize {
    let mut n = 0;
    for (other, value) in rows {
        if other == user {
            n += value.items.len();
        }
    }
    n
}
#[inline(never)]
pub fn merge(rows: LinkedList<Vec<(Address, Summary)>>, found: &mut dyn FnMut(Address, Summary)) {
    each(rows.into_iter().flatten(), found)
}
#[inline(never)]
pub fn count(rows: LinkedList<Vec<(Address, Summary)>>, user: Address) -> usize {
    items(rows.into_iter().flatten(), user)
}
