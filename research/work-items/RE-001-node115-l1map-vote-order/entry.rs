// MIT. L1Map entry using the validator vote action as the key.
#![allow(dead_code)]
#[path = "../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod l1_map;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod outer;
#[cfg(not(reverse_key))]
use action::ValidatorL1VoteAction as Key;
#[cfg(reverse_key)]
type Key = std::cmp::Reverse<action::ValidatorL1VoteAction>;
use outer::{Entry, L1Map};

// Nested layout from RE-001-foundation-vote-value/value.rs (MIT).
type Set = L1Map<[u8; 20], ()>;
pub struct Pair(Set, Set);
#[repr(C)]
pub struct Inner(L1Map<(), Pair>, u64);
#[repr(C)]
pub struct Vote(
    String,
    L1Map<(), Inner>,
    [u64; 2],
    L1Map<[u8; 20], u64>,
    [u64; 3],
);
const _: () = {
    assert!(size_of::<Key>() == 176 && size_of::<Vote>() == 128);
    assert!(std::mem::offset_of!(Vote, 1) == 24 && std::mem::offset_of!(Vote, 3) == 72);
    assert!(size_of::<Inner>() == 40 && size_of::<Pair>() == 64);
};

#[unsafe(no_mangle)]
pub fn lookup(map: &mut L1Map<Key, Vote>, key: Key) -> Entry<'_, Key, Vote> {
    map.entry(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use action::{OutcomeDeployOperation as Op, *};
    use base_types::H160;

    fn user(b: u8) -> User {
        User(Address(H160([b; 20])))
    }

    fn value() -> Vote {
        Vote(String::new(), L1Map::new(), [0; 2], L1Map::new(), [0; 3])
    }

    fn p(s: &str, flag: bool) -> Key {
        Key::P(UnvalidatedString(UnvalidatedCollection(s.into())), flag)
    }

    #[test]
    fn rank_and_payload_order() {
        let keys = [
            Key::D(Text("z".into())),
            Key::Q(user(1), true),
            Key::Q(user(2), false),
            Key::C(Unvalidated(TokenName("a".into())), user(0)),
            Key::C(Unvalidated(TokenName("a".into())), user(1)),
            p("", false),
            p("a", false),
            p("a", true),
            p("aa", false),
            Key::G(Unvalidated(PerpCoin("".into())), true),
            Key::O(Op::ChangeOutcomeDescription {
                outcome: Index(9),
                description: Text("z".into()),
            }),
            Key::O(Op::ChangeQuestionDescription {
                question: Index(0),
                description: Text("a".into()),
            }),
            Key::O(Op::SetSubDeployers(UnvalidatedCollection(vec![]))),
            Key::E {
                token: Unvalidated(Token(0)),
                technical_staker: user(0),
                treasury_staker: user(1),
                treasury_evm_address: user(2).0,
                evm_rebalance_contract: user(3).0,
            },
        ];
        for (i, left) in keys.iter().enumerate() {
            for (j, right) in keys.iter().enumerate() {
                assert_eq!(left.cmp(right), i.cmp(&j));
            }
        }
    }

    #[test]
    fn occupied_ring_and_miss_promotion() {
        assert_eq!(size_of::<(Key, Vote)>(), 304);
        assert_eq!(std::mem::offset_of!((Key, Vote), 1), 176);
        let mut map = L1Map::Small([(p("a", false), value())].into());
        assert!(matches!(
            lookup(&mut map, p("a", false)),
            Entry::Occupied(_)
        ));
        assert!(!map.is_large());
        lookup(&mut map, p("a", true)).or_insert_with(value);
        assert!(map.is_large());
        assert_eq!(map.len(), 2);
        assert!(matches!(lookup(&mut map, p("a", true)), Entry::Occupied(_)));
        let mut empty = L1Map::new();
        assert!(matches!(lookup(&mut empty, p("", false)), Entry::Vacant(_)));
        assert!(empty.is_large());
    }
}

// MIT allocator declarations from RE-008-node115-l1map-entry-layouts/candidate.rs.
// For the static cdylib only. Tests use the system allocator.
#[cfg(not(test))]
mod jem {
    //! Stand-in for a tikv-jemallocator style global allocator: malloc for small aligned layouts,
    //! mallocx otherwise, sdallocx on free. Its calls become GOT calls in the compiled body.
    use std::alloc::{GlobalAlloc, Layout};
    pub struct Jemalloc;
    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l);
            if f == 0 {
                unsafe { _rjem_malloc(l.size()) }
            } else {
                unsafe { _rjem_mallocx(l.size(), f) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
        }
    }
}

// A second tree operation keeps find_key_index separate.
#[cfg(not(single_user))]
#[unsafe(no_mangle)]
pub fn cut(
    m: &mut std::collections::BTreeMap<Key, Vote>,
    key: &Key,
) -> std::collections::BTreeMap<Key, Vote> {
    m.split_off(key)
}
