// MIT. Inferred address lookup and result layout for node #115.
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};

type Address = [u8; 20];

#[repr(C)]
pub struct Entry {
    data: [u64; 20],
    next: Address,
}

type Rows = VecDeque<(Address, Entry)>;

pub enum Map {
    Small(Rows),
    Tree(BTreeMap<Address, Entry>),
}

#[repr(C)]
pub struct Exchange {
    pad: [u64; 323],
    links: Map,
}

// Keep the node’s out-of-line deque search boundary.
mod deque {
    use super::*;
    #[inline(never)]
    #[no_mangle]
    pub fn search(rows: &Rows, key: &Address) -> Result<usize, usize> {
        rows.binary_search_by(|v| v.0.cmp(key))
    }
}

use deque::search;

impl Map {
    fn get(&self, key: &Address) -> Option<&Entry> {
        match self {
            Self::Small(rows) => search(rows, key)
                .ok()
                .and_then(|i| rows.get(i))
                .map(|v| &v.1),
            Self::Tree(tree) => tree.get(key),
        }
    }
}

// A miss writes only the tag. The key is initialized exactly when valid is true.
#[repr(C)]
pub struct Answer {
    valid: bool,
    key: std::mem::MaybeUninit<Address>,
}

#[inline(always)]
fn lookup(ex: &Exchange, key: &Address) -> Option<Address> {
    // Keep each probe in local storage, as in the two observed search calls.
    let first = ex.links.get(&{ *key })?;
    Some({
        let second_key = {
            let mut bytes = [0; 20];
            bytes.copy_from_slice(&first.next);
            bytes
        };
        // A missing second entry leaves the first address intact.
        let second = ex.links.get(&second_key);
        second.map_or(first.next, |v| v.next)
    })
}

#[no_mangle]
pub fn resolve(ex: &Exchange, key: &Address) -> Answer {
    match lookup(ex, key) {
        None => Answer {
            valid: false,
            key: std::mem::MaybeUninit::uninit(),
        },
        Some(v) => Answer {
            valid: true,
            key: std::mem::MaybeUninit::new(v),
        },
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Exchange, links) == 0xa18);
    assert!(size_of::<Entry>() == 0xb8);
    assert!(offset_of!(Entry, next) == 0xa0);
    assert!(size_of::<(Address, Entry)>() == 0xd0);
    assert!(offset_of!((Address, Entry), 1) == 0x18);
    assert!(offset_of!(Answer, key) == 1);
    assert!(size_of::<Answer>() == 21);
};

fn main() {}
