//! Validator jailing.
//! Names are ours. Functions marked "contract" have opaque or stand-in bodies.
//!
//! The modules compile in their own codegen units and are inlined at ThinLTO
//! time, as they appear to be in the node.
#![allow(dead_code)]
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
pub mod l1_map {
    use super::black_box;
    use std::collections::{BTreeMap, VecDeque, btree_map};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    /// Contract.
    #[inline(never)]
    pub fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        black_box((d, k));
        black_box(Ok(0))
    }
    pub enum Occupied<'a, K, V> {
        Large(btree_map::OccupiedEntry<'a, K, V>),
        Small {
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
    }
    pub enum Vacant<'a, K, V> {
        Large(btree_map::VacantEntry<'a, K, V>),
        Small {
            key: K,
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.get(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.get(k),
            }
        }
        /// Contract.
        #[inline(never)]
        pub fn entry(&mut self, mut k: K) -> Entry<'_, K, V> {
            black_box(&mut k);
            match self {
                Self::Large(m) => match m.entry(k) {
                    btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                    btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
                },
                Self::Small(d) => match position(d, &k) {
                    Ok(at) => Entry::Occupied(Occupied::Small { rows: d, at }),
                    Err(at) => Entry::Vacant(Vacant::Small { key: k, rows: d, at }),
                },
            }
        }
    }
    impl<'a, K: Ord, V> Entry<'a, K, V> {
        /// Contract.
        #[inline(never)]
        pub fn or_insert(self, v: V) -> &'a mut V {
            match self {
                Entry::Occupied(Occupied::Large(e)) => e.into_mut(),
                Entry::Occupied(Occupied::Small { rows, at }) => &mut rows[at].1,
                Entry::Vacant(Vacant::Large(e)) => e.insert(v),
                Entry::Vacant(Vacant::Small { key, rows, at }) => {
                    rows.insert(at, (key, v));
                    &mut rows[at].1
                }
            }
        }
    }
}
/// The layers of the standard set insert, spelled out so that they compile here.
pub mod sets {
    use std::collections::{BTreeMap, btree_map::*};
    pub struct Set<K>(BTreeMap<K, ()>);
    /// Contract: the vacant insert.
    #[inline(never)]
    pub fn put<K: Ord>(e: VacantEntry<'_, K, ()>, v: ()) -> OccupiedEntry<'_, K, ()> {
        e.insert_entry(v)
    }
    fn vacant<'a, K: Ord>(e: VacantEntry<'a, K, ()>, v: ()) -> &'a mut () {
        put(e, v).into_mut()
    }
    fn map_insert<K: Ord>(m: &mut BTreeMap<K, ()>, k: K, v: ()) -> Option<()> {
        match m.entry(k) {
            Entry::Occupied(mut e) => Some(e.insert(v)),
            Entry::Vacant(e) => {
                vacant(e, v);
                None
            }
        }
    }
    impl<K: Ord> Set<K> {
        pub fn insert(&mut self, k: K) -> bool {
            map_insert(&mut self.0, k, ()).is_none()
        }
    }
}
pub mod error {
    use super::black_box;
    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        NoProfile = 0x95,
        Last = 0x1a1,
    }
    impl Drop for UserError {
        #[inline]
        fn drop(&mut self) {
            drop_error(self)
        }
    }
    /// Contract.
    #[inline(never)]
    fn drop_error(e: &mut UserError) {
        black_box(e);
    }
}
pub mod chain {
    use super::*;
    use std::{
        collections::{BTreeSet, btree_set},
        sync::LazyLock,
    };
    /// Contract: the protected validators of the other chains.
    unsafe extern "Rust" {
        safe fn private_ip_users(chain: u8) -> &'static LazyLock<BTreeSet<Address>>;
    }
    macro_rules! pad {
    ($i:ident: $($x:tt)*) => { $( black_box((&*$i, $x)); )* };
}
    /// Contract. The padding keeps it too big to inline; an inline(never) hint
    /// would change how the caller's loop is optimized.
    pub fn step<'a>(i: &mut btree_set::Iter<'a, Address>) -> Option<&'a Address> {
        pad!(i: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39);
        i.next()
    }
    static LOCAL: LazyLock<BTreeSet<Address>> = LazyLock::new(|| black_box(BTreeSet::new()));
    /// A lazy static that the function forces and does not read.
    pub static GATE: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1; 3]));
    pub struct Steps<'a>(pub btree_set::Iter<'a, Address>);
    impl<'a> Iterator for Steps<'a> {
        type Item = &'a Address;
        #[inline]
        fn next(&mut self) -> Option<&'a Address> {
            step(&mut self.0)
        }
    }
    pub fn protected(chain: u8) -> &'static BTreeSet<Address> {
        if chain == 3 {
            &LOCAL
        } else {
            unsafe { &*(private_ip_users(chain) as *const _ as *const BTreeSet<Address>) }
        }
    }
    pub fn warm() {
        LazyLock::force(&GATE);
    }
}
pub mod staking {
    use super::{chain::*, error::*, l1_map::*, sets::*, *};
    use std::{collections::BTreeSet, num::NonZeroI32};
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    #[repr(C)]
    pub struct Time {
        secs: u32,
        nanos: u32,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    #[repr(C)]
    pub struct Moment {
        date: NonZeroI32,
        time: Time,
    }
    #[repr(C)]
    pub struct Profile {
        name: String,
        description: String,
        commission: u64,
        ip: [u8; 4],
        signer: Address,
        tail: [u8; 8],
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 26],
        profiles: L1Map<Address, Profile>,
        b: [u64; 18],
        jailed: Set<Address>,
        c: [u64; 2],
        until: L1Map<Address, Moment>,
    }
    /// Contract: may this protected validator be jailed?
    unsafe extern "Rust" {
        safe fn may_jail(s: &Staking, chain: u8, user: Address) -> bool;
    }
    /// Contract: the entry lookup.
    #[inline(never)]
    fn until_entry(m: &mut L1Map<Address, Moment>, k: Address) -> Entry<'_, Address, Moment> {
        match m {
            L1Map::Large(m) => match m.entry(k) {
                std::collections::btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                std::collections::btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
            },
            L1Map::Small(d) => {
                let at = black_box(0);
                Entry::Vacant(Vacant::Small { key: k, rows: d, at })
            }
        }
    }
    impl Staking {
        fn signer_of(&self, user: Address) -> Result<Address, UserError> {
            let p = self.profiles.get(&user).ok_or(UserError::NoProfile)?;
            Ok(p.signer)
        }
        #[unsafe(no_mangle)]
        pub fn jail_signer(&mut self, chain: u8, signer: Address, until: Option<Moment>) {
            let user = Steps(protected(chain).iter())
                .find(|u| self.signer_of(**u).is_ok_and(|s| s == signer))
                .copied();
            if let Some(user) = user {
                if !may_jail(self, chain, user) {
                    return;
                }
            }
            warm();
            self.jailed.insert(signer);
            if let Some(until) = until {
                let row = until_entry(&mut self.until, signer).or_insert(until);
                if until > *row {
                    *row = until
                }
            }
        }
    }
    #[unsafe(no_mangle)]
    pub fn keep_jail(s: &mut Staking, k: Address, m: Moment) -> bool {
        s.until.entry(k).or_insert(m).date.get() == 4
    }
}
