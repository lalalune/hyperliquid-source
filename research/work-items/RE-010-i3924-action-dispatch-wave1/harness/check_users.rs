#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext_abi::{Addr, ErrC, Val184};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[repr(C)]
pub struct Exchange1<A> {
    pub aux: A,
    pub pad0: [u8; 0xa18],
    pub map: L1Map<Addr, Val184>,
    pub pad1: [u8; 0x41e8 - 0xa18 - 32],
    pub set: BTreeSet<Addr>,
}

pub struct LiveAux(pub [u64; 0xb70 / 8]);

pub mod other_cgu {
    use super::*;

    #[inline(never)]
    pub fn find_val184(d: &VecDeque<(Addr, Val184)>, k: &Addr) -> Result<usize, usize> {
        if black_box(false) {
            panic!("oob");
        }
        d.binary_search_by(|(x, _)| x.cmp(k))
    }

    #[inline(never)]
    pub fn check_pair<A>(ex: &Exchange1<A>, u1: &Addr, u2: &Addr) -> bool {
        black_box(ex as *const _ as usize);
        u1.0[0] == u2.0[0]
    }
}

pub mod handler {
    use super::*;

    pub struct Caller;

    impl L1Map<Addr, Val184> {
        fn contains_val(&self, k: Addr) -> bool {
            match self {
                Self::Small(rows) => other_cgu::find_val184(rows, &k).is_ok(),
                Self::Large(tree) => tree.contains_key(&k),
            }
        }
    }

    #[inline(never)]
    pub(crate) fn check_users<A>(u1: &Addr, u2: &Addr, ex: &Exchange1<A>) -> Result<(), ErrC> {
        if !ex.set.contains(u1) {
            return Err(ErrC::E24);
        }
        if u2 == u1 {
            return Ok(());
        }
        if !ex.map.contains_val(*u1) {
            return Err(ErrC::E24);
        }
        if other_cgu::check_pair(ex, u1, u2) {
            Ok(())
        } else {
            Err(ErrC::E80(*u2, *u1))
        }
    }

    pub fn run_noop(u1: &Addr, u2: &Addr, ex: &Exchange1<()>) -> Result<(), ErrC> {
        let r = check_users(u1, u2, ex);
        black_box(&r);
        r
    }

    pub fn run_live(u1: &Addr, u2: &Addr, ex: &Exchange1<LiveAux>) -> Result<(), ErrC> {
        let r = check_users(u1, u2, ex);
        black_box(&r);
        r
    }
}

impl handler::Caller {
    #[inline(never)]
    pub fn c1(u1: &Addr, u2: &Addr, ex: &Exchange1<()>) -> Result<(), ErrC> {
        handler::run_noop(u1, u2, ex)
    }

    #[inline(never)]
    pub fn c2(u1: &Addr, u2: &Addr, ex: &Exchange1<LiveAux>) -> Result<(), ErrC> {
        handler::run_live(u1, u2, ex)
    }
}

#[cfg(not(test))]
fn main() {
    black_box(handler::Caller::c1 as *const ());
    black_box(handler::Caller::c2 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ex(set: BTreeSet<Addr>, map: L1Map<Addr, Val184>) -> Exchange1<()> {
        Exchange1 {
            aux: (),
            pad0: [0; 0xa18],
            map,
            pad1: [0; 0x41e8 - 0xa18 - 32],
            set,
        }
    }

    #[test]
    fn check_users_all_branches() {
        let u1 = Addr([0x10; 20]);
        let mut u2_ok_arr = [0x99; 20];
        u2_ok_arr[0] = 0x10;
        let u2_ok = Addr(u2_ok_arr);
        let u2_bad = Addr([0x20; 20]);

        let mut set = BTreeSet::new();
        let ex_empty = make_ex(set.clone(), L1Map::Small(VecDeque::new()));
        assert_eq!(handler::check_users(&u1, &u1, &ex_empty), Err(ErrC::E24));

        set.insert(u1);
        let ex_no_map = make_ex(set.clone(), L1Map::Small(VecDeque::new()));
        // Self-check short-circuits before checking ex.map.
        assert_eq!(handler::check_users(&u1, &u1, &ex_no_map), Ok(()));
        assert_eq!(handler::check_users(&u1, &u2_ok, &ex_no_map), Err(ErrC::E24));

        let mut vd = VecDeque::new();
        vd.push_back((u1, Val184([0; 23])));
        let ex_small = make_ex(set.clone(), L1Map::Small(vd));
        assert_eq!(handler::check_users(&u1, &u2_ok, &ex_small), Ok(()));
        assert_eq!(
            handler::check_users(&u1, &u2_bad, &ex_small),
            Err(ErrC::E80(u2_bad, u1))
        );

        let mut bt = BTreeMap::new();
        bt.insert(u1, Val184([1; 23]));
        let ex_large = make_ex(set, L1Map::Large(bt));
        assert_eq!(handler::check_users(&u1, &u2_ok, &ex_large), Ok(()));
        assert_eq!(
            handler::check_users(&u1, &u2_bad, &ex_large),
            Err(ErrC::E80(u2_bad, u1))
        );
    }
}
