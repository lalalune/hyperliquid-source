//! Handler that acts for another user: the named user must be linked to the caller.
#![allow(dead_code)]
mod types;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The recording router passes a state with one field that is 0xb70 bytes longer.
const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct State {
    p0: [u8; 0xb78 + LONGER],
    pub marks: [u64; 32],
    p1: [u8; 0x3428],
    pub links: Links,
}
pub type Links = small::Map<User, Option<User>>;
#[repr(C)]
pub struct Request { head: [u64; 5], pub user: User }

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, marks) == 0xb78 + LONGER && at!(State, links) == 0x40a0 + LONGER);
    assert!(at!(Request, user) == 0x28 && size_of::<(User, Option<User>)>() == 41);
};

mod small {
    use super::*;
    /// Sorted ring for few entries, tree for many.
    pub enum Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
    impl<K: Ord, V> Map<K, V> {
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Ring(r) => {
                    r.binary_search_by(|(at, _)| at.cmp(key)).ok().and_then(|i| r.get(i)).map(|(_, v)| v)
                }
                Self::Tree(t) => t.get(key),
            }
        }
    }
}
mod lookup {
    use super::*;
    /// One more call level. ThinLTO lowers its import limit per level, so `search_tree` stays a call.
    pub fn owner(links: &Links, user: User) -> Option<&User> {
        links.get(&user).and_then(|owner| owner.as_ref())
    }
}

/// Stand-in for a callee outside this comparison.
#[inline(never)]
pub fn mark(marks: &mut [u64; 32], user: &User) {
    b((marks, user));
}

#[inline]
fn check_link(s: &State, user: User, caller: &User) -> Check {
    let linked = match lookup::owner(&s.links, user) {
        Some(&owner) => owner == *caller,
        None => false,
    };
    if linked { Ok(()) } else { Err(Error::Linked("Trading user is not linked to this user.".to_string())) }
}

pub fn linked(v: &Request, caller: &User, s: &mut State) -> Reply {
    let user = v.user;
    check_link(s, user, caller)?;
    mark(&mut s.marks, &user);
    Ok(Resp::Done)
}

/// Other instances of the std map and search code, so that each keeps its own codegen unit.
mod others {
    use super::*;
    #[inline(never)]
    pub fn has<const N: usize>(t: &BTreeMap<[u8; N], [u16; N]>, k: &[u8; N]) -> bool { t.get(k).is_some() }
    #[inline(never)]
    pub fn has_user(t: &BTreeMap<User, Option<User>>, k: &User) -> bool { t.get(k).is_some() }
    #[inline(never)]
    pub fn has_both(t: &BTreeMap<User, Option<User>>, k: &User, l: &User) -> bool {
        t.contains_key(k) | t.contains_key(l)
    }
}
macro_rules! instances { ($($n:literal)*) => { $( b(others::has::<$n> as *const ()); )* } }

fn main() {
    b(linked as *const ());
    instances!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35
        36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60);
    b((others::has_user as *const (), others::has_both as *const ()));
}
