#![forbid(unsafe_code)]
use indexmap::{map::RawEntryApiV1, IndexMap};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User([u8; 20]);

impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        feed(state, &self.0);
    }
}

#[inline(never)]
fn feed<H: std::hash::Hasher>(h: &mut H, data: &[u8]) {
    h.write(data)
}
#[repr(C)]
pub struct Tracker {
    accounts: IndexMap<User, Vec<User>>,
    masters: IndexMap<User, User>,
}

#[inline(never)]
pub fn master(tracker: &Tracker, user: &User) -> Option<User> {
    tracker.masters.get(user).copied()
}

#[inline(never)]
pub fn member(tracker: &Tracker, user: &User) -> bool {
    tracker.masters.contains_key(user)
}

#[inline(never)]
fn lookup(tracker: &Tracker, hash: u64, user: &User) -> Option<User> {
    tracker
        .masters
        .raw_entry_v1()
        .from_key_hashed_nocheck(hash, user)
        .map(|(_, v)| *v)
}

#[inline(never)]
fn register(tracker: &mut Tracker, user: User, owner: User) {
    tracker.masters.insert(user, owner);
}

#[inline(never)]
fn short(s: std::hash::RandomState, key: &[u8; 16]) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = s.build_hasher();
    feed(&mut h, key);
    h.finish()
}
fn main() {
    black_box(short as fn(std::hash::RandomState, &[u8; 16]) -> u64);

    black_box(register as fn(&mut Tracker, User, User));
    black_box(master as fn(&Tracker, &User) -> Option<User>);
    black_box(member as fn(&Tracker, &User) -> bool);
    black_box(lookup as fn(&Tracker, u64, &User) -> Option<User>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_reverse_keys_resolve() {
        let owner = User([42; 20]);
        let child = User([1; 20]);
        let mut tracker = Tracker {
            accounts: IndexMap::new(),
            masters: IndexMap::new(),
        };
        tracker.accounts.insert(owner, vec![child]);
        assert!(!member(&tracker, &child));
        assert!(master(&tracker, &child).is_none());
        register(&mut tracker, child, owner);
        let mut other = child;
        other.0[19] ^= 1;
        register(&mut tracker, other, child);
        for i in 0..20 {
            let mut key = child;
            key.0[i] ^= 2;
            assert!(!member(&tracker, &key));
            assert!(master(&tracker, &key).is_none());
        }
        assert!(!member(&tracker, &owner));
        assert!(master(&tracker, &owner).is_none());
        assert!(member(&tracker, &child));
        assert!(master(&tracker, &child) == Some(owner));
        assert!(master(&tracker, &other) == Some(child));
    }
}
