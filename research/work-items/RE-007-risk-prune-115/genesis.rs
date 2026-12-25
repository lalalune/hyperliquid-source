//! RE-007 #3916. Linux x86-64 node 115 user balance writer, 0x3bf9360.
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! Adapted from the repository's MIT RE-004-genesis-existing-115 harness.
//! Genesis is an inferred 88-byte value. The user map starts at offset zero.
#![forbid(unsafe_code)]
use std::collections::BTreeSet;
use std::sync::LazyLock;

mod map;
use map::{Entry, L1Map};

#[repr(C)]
#[derive(Default)]
struct Genesis {
    users: L1Map<[u8; 20], u64>,
    existing: L1Map<usize, u64>,
    blacklist: BTreeSet<[u8; 20]>,
}

#[repr(C)]
pub struct State {
    prefix: [u8; 0x4f0],
    genesis: L1Map<usize, Genesis>,
}

// The writer forces the shared cell but never reads its payload.
// Use a local inert initializer of the measured width.
static GUARD: LazyLock<[u64; 3]> = LazyLock::new(|| [0; 3]);

#[inline(never)]
pub fn write_users(s: &mut State, token: usize, rows: &[([u8; 20], u64)]) {
    for &(ref key, amount) in rows {
        let row = map::user_balance(&mut s.genesis, token);
        let changed = match row.users.user_entry(key) {
            Entry::Vacant(e) => {
                e.insert(amount);
                false
            }
            Entry::Occupied(e) => {
                let v = e.into_mut();
                let different = amount != *v;
                *v = amount;
                different
            }
        };
        if changed {
            #[cfg(test)]
            FORCES.with(|n| n.set(n.get() + 1));
            LazyLock::force(&GUARD);
        }
    }
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(write_users as fn(&mut State, usize, &[([u8; 20], u64)]));
}

#[cfg(test)]
thread_local! {
    static FORCES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn key(n: u8) -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[19] = n;
        bytes
    }

    fn state() -> State {
        State {
            prefix: [0x35; 0x4f0],
            genesis: L1Map::default(),
        }
    }

    #[test]
    fn layout_and_empty_input() {
        assert_eq!(offset_of!(State, genesis), 0x4f0);
        assert_eq!(size_of::<Genesis>(), 88);
        assert_eq!(offset_of!(Genesis, users), 0);
        assert_eq!(offset_of!(Genesis, existing), 32);
        type Row = ([u8; 20], u64);
        assert_eq!(size_of::<Row>(), 32);
        assert_eq!(offset_of!(Row, 1), 24);
        assert_eq!(size_of_val(&GUARD), 32);
        let mut s = state();
        write_users(&mut s, usize::MAX, &[]);
        assert!(s.genesis.is_empty());
    }

    #[test]
    fn ordered_writes_and_guard() {
        FORCES.set(0);
        let mut s = state();
        write_users(&mut s, 0, &[(key(0), 0), (key(1), u64::MAX), (key(0), 0)]);
        assert_eq!(FORCES.get(), 0);
        write_users(
            &mut s,
            0,
            &[(key(1), 0), (key(1), 1), (key(1), 1), (key(1), 0)],
        );
        assert_eq!(FORCES.get(), 3);
        let rows = &s.genesis.get(&0).unwrap().users;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.get(&key(1)), Some(&0));
    }

    #[test]
    fn promote_only_on_miss_and_preserve_neighbours() {
        FORCES.set(0);
        let mut s = state();
        for token in 0..65 {
            write_users(&mut s, token, &[(key(0), 0)]);
        }
        assert!(s.genesis.is_large());
        let row = s.genesis.get_mut(&7).unwrap();
        row.existing.insert(2, 99);
        row.blacklist.insert(key(1));
        for n in (1..64).rev() {
            write_users(&mut s, 7, &[(key(n), 42)]);
        }
        write_users(&mut s, 7, &[(key(0), 1)]);
        assert!(!s.genesis.get(&7).unwrap().users.is_large());
        write_users(&mut s, 7, &[(key(64), 2), (key(64), 2), (key(2), u64::MAX)]);
        let row = s.genesis.get(&7).unwrap();
        assert!(row.users.is_large());
        assert_eq!(row.users.len(), 65);
        assert_eq!(row.users.get(&key(0)), Some(&1));
        assert_eq!(row.users.get(&key(2)), Some(&u64::MAX));
        assert_eq!(row.users.get(&key(64)), Some(&2));
        assert_eq!(FORCES.get(), 2);
        assert_eq!(row.existing.get(&2), Some(&99));
        assert!(row.blacklist.contains(&key(1)));
        assert_eq!(s.genesis.get(&8).unwrap().users.get(&key(0)), Some(&0));
        assert_eq!(s.prefix, [0x35; 0x4f0]);
    }

    #[test]
    fn demote_below_32_before_lookup() {
        for n in [31, 32] {
            let mut s = state();
            let row = s.genesis.entry(1).or_default();
            row.users = L1Map::Large((0..n).map(|i| (key(i), 1)).collect());
            write_users(&mut s, 1, &[(key(1), 2)]);
            let rows = &s.genesis.get(&1).unwrap().users;
            assert_eq!(rows.is_large(), n == 32);
            assert_eq!(rows.get(&key(1)), Some(&2));
        }
    }
}
