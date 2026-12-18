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
pub fn write_existing(s: &mut State, token: usize, rows: &[(usize, u64)]) {
    for &(key, amount) in rows {
        let row = s.genesis.entry(token).or_default();
        let changed = match row.existing.entry(key) {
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

#[cfg(test)]
thread_local! {
    static FORCES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn state() -> State {
        State {
            prefix: [0x5a; 0x4f0],
            genesis: L1Map::new(),
        }
    }

    #[test]
    fn layout() {
        assert_eq!(offset_of!(State, genesis), 0x4f0);
        assert_eq!(size_of::<Genesis>(), 88);
        assert_eq!(offset_of!(Genesis, existing), 32);
        assert_eq!(size_of::<(usize, u64)>(), 16);
        assert_eq!(size_of_val(&GUARD), 32);
    }

    #[test]
    fn empty_and_overwrite_order() {
        let mut s = state();
        FORCES.set(0);
        write_existing(&mut s, 7, &[]);
        assert!(s.genesis.is_empty());
        write_existing(&mut s, 7, &[(0, 0), (usize::MAX, u64::MAX), (0, 0)]);
        assert_eq!(FORCES.get(), 0);
        write_existing(&mut s, 7, &[(0, 8), (0, 8), (0, 0), (0, 5)]);
        assert_eq!(FORCES.get(), 3);
        let m = &s.genesis.get(&7).unwrap().existing;
        assert_eq!(m.get(&0), Some(&5));
        assert_eq!(m.get(&usize::MAX), Some(&u64::MAX));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn ring_and_tree_updates() {
        let mut s = state();
        FORCES.set(0);
        for i in (0..64).rev() {
            write_existing(&mut s, 1, &[(i, i as u64)]);
        }
        write_existing(&mut s, 1, &[(12, 12)]);
        assert!(!s.genesis.get(&1).unwrap().existing.is_large());
        write_existing(&mut s, 1, &[(64, 3), (64, 3), (65, u64::MAX)]);
        assert_eq!(FORCES.get(), 0);
        write_existing(&mut s, 1, &[(65, 0), (12, 1), (65, 0)]);
        assert_eq!(FORCES.get(), 2);
        let m = &s.genesis.get(&1).unwrap().existing;
        assert!(m.is_large());
        assert_eq!(m.len(), 66);
        assert_eq!(m.get(&65), Some(&0));
        assert_eq!(m.get(&12), Some(&1));
        assert_eq!(m.get(&13), Some(&13));
    }

    #[test]
    fn separate_tokens_and_neighbours() {
        let mut s = state();
        for i in 0..66 {
            write_existing(&mut s, i, &[(4, i as u64)]);
        }
        assert!(s.genesis.is_large());
        let row = s.genesis.get_mut(&2).unwrap();
        row.users.insert([9; 20], 47);
        row.blacklist.insert([5; 20]);
        write_existing(&mut s, 2, &[(4, 111)]);
        let row = s.genesis.get(&2).unwrap();
        assert_eq!(row.existing.get(&4), Some(&111));
        assert_eq!(row.users.get(&[9; 20]), Some(&47));
        assert!(row.blacklist.contains(&[5; 20]));
        assert_eq!(s.genesis.get(&3).unwrap().existing.get(&4), Some(&3));
        assert_eq!(s.prefix, [0x5a; 0x4f0]);
    }
}
