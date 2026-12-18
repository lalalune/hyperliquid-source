//! RE-008 #3928 protected validator scan, node 115. Static codegen only.
//! Signer and error cleanup are ABI contracts.
#![allow(dead_code)]
use std::collections::{BTreeSet, btree_map, vec_deque};
type Address = [u8; 20];
#[repr(C)]
pub struct State {
    prefix: [u64; 48],
    jailed: BTreeSet<Address>,
    padding: [u64; 10],
    retired: Map,
}
mod err {
    #[repr(u16)]
    pub enum Error {
        Wide([u128; 6]),
        Missing = 0x95,
        Last = 0x1a1,
    }
    #[inline(never)]
    fn discard(e: &mut Error) {
        unsafe extern "Rust" {
            safe fn cleanup(e: &mut Error);
        }
        cleanup(e);
    }
    impl Drop for Error {
        #[inline]
        fn drop(&mut self) {
            discard(self);
        }
    }
}
unsafe extern "Rust" {
    safe fn signer(s: &State, k: &Address) -> Result<Address, err::Error>;
}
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

use std::collections::{BTreeMap, VecDeque};
use std::sync::LazyLock;
pub enum Map {
    Ring(VecDeque<(Address, Retired)>),
    Tree(BTreeMap<Address, Retired>),
}
unsafe extern "Rust" {
    safe fn initial_exempt() -> BTreeSet<Address>;
    safe fn foundation_validators(chain: u8) -> &'static BTreeSet<Address>;
}
static MAIN: LazyLock<BTreeSet<Address>> = LazyLock::new(|| initial_exempt());
#[unsafe(no_mangle)]
pub fn guard(state: &State, chain: u8, actor: &Address) -> bool {
    let protected = if chain == 3 {
        &*MAIN
    } else {
        foundation_validators(chain)
    };
    if !protected.contains(actor) {
        return true;
    }
    let current = protected
        .iter()
        .copied()
        .filter(|k| signer(state, &k.clone()).is_ok_and(|s| state.jailed.contains(&s)));
    let rows = match &state.retired {
        Map::Ring(r) => Rows::Ring(r.iter()),
        Map::Tree(t) => Rows::Tree(t.iter()),
    };
    let retired = rows.map(|(_, r)| r.owner).filter(|k| protected.contains(k));
    current.chain(retired).find(move |k| k != actor).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CLEANUPS: AtomicUsize = AtomicUsize::new(0);
    static OTHER: LazyLock<BTreeSet<Address>> = LazyLock::new(|| BTreeSet::from([key(2)]));

    fn key(i: u8) -> Address {
        let mut a = [0; 20];
        a[19] = i;
        a
    }

    #[unsafe(no_mangle)]
    fn initial_exempt() -> BTreeSet<Address> {
        BTreeSet::from([key(1), key(2), key(3)])
    }

    #[unsafe(no_mangle)]
    fn foundation_validators(chain: u8) -> &'static BTreeSet<Address> {
        assert_ne!(chain, 3);
        &OTHER
    }

    #[unsafe(no_mangle)]
    fn signer(_: &State, k: &Address) -> Result<Address, err::Error> {
        match k[19] {
            1 => Err(err::Error::Missing),
            i => Ok(key(i + 10)),
        }
    }

    #[unsafe(no_mangle)]
    fn cleanup(_: &mut err::Error) {
        CLEANUPS.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn guard_paths() {
        assert_eq!(std::mem::offset_of!(State, jailed), 0x180);
        assert_eq!(std::mem::offset_of!(State, retired), 0x1e8);
        assert_eq!(std::mem::size_of::<Result<Address, err::Error>>(), 112);
        let mut state = State {
            prefix: [0; 48],
            padding: [0; 10],
            jailed: BTreeSet::from([key(12)]),
            retired: Map::Ring(VecDeque::new()),
        };
        assert!(guard(&state, 3, &key(2)));
        assert_eq!(CLEANUPS.load(Ordering::Relaxed), 1);
        assert!(!guard(&state, 3, &key(3)));
        assert!(guard(&state, 3, &key(4)));
        state.jailed.insert(key(13));
        assert!(!guard(&state, 3, &key(2)));
        assert!(guard(&state, 2, &key(2)));
        state.jailed.clear();
        let row = |i| Retired {
            sequence: u64::MAX,
            owner: key(i),
        };
        state.retired = Map::Ring(VecDeque::from([(key(3), row(2)), (key(5), row(4))]));
        assert!(guard(&state, 3, &key(2)));
        state.retired = Map::Tree(BTreeMap::from([(key(5), row(3))]));
        assert!(!guard(&state, 3, &key(2)));
        assert!(guard(&state, 2, &key(2)));
    }
}
