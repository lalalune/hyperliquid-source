//! Validator lifecycle of a staking state, node #115 `0x3c3d480`: register, change the profile, or
//! unregister. All names are ours. `verify.py` compiles this as a library crate `p`.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use l1_map::L1Map;
use time::Moment;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

/// Scaffolding: functions of a fixed size that move the borders between codegen units.
macro_rules! ballast { ($($name:ident)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $name(x: u64) {
        ballast!(@ x 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29);
    }
)* }; (@ $x:ident $($n:literal)*) => { $(std::hint::black_box($x + $n);)* } }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain { A, B, C, D }

pub fn words(a: &Address) -> (u64, u64, u32) { let b = &a.0; (u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap()), u32::from_le_bytes(b[16..].try_into().unwrap())) }
pub mod time {
    use std::num::NonZeroI32;
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Moment { date: NonZeroI32, secs: u32, frac: u32 }
    unsafe extern "Rust" {
        safe fn add_secs(t: &Moment, secs: f64) -> Moment;
    }
    impl Moment {
        pub const EPOCH: Moment = Moment { date: NonZeroI32::new(0xf6401a).unwrap(), secs: 0, frac: 0 };
        #[inline]
        pub fn after(self, secs: f64) -> Moment { add_secs(&self, secs) }
    }
}

/// Iterators of [`L1Map`].
pub mod l1_iter {
    use std::collections::{btree_map, vec_deque};
    ballast! {
        kl1_iter_0 kl1_iter_1 kl1_iter_2 kl1_iter_3 kl1_iter_4 kl1_iter_5 kl1_iter_6 kl1_iter_7
        kl1_iter_8 kl1_iter_9 kl1_iter_10 kl1_iter_11 kl1_iter_12 kl1_iter_13 kl1_iter_14 kl1_iter_15
        kl1_iter_16 kl1_iter_17 kl1_iter_18 kl1_iter_19
    }
    pub enum Rows<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Rows<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
                Self::Large(rows) => rows.next(),
            }
        }
    }
    pub enum IntoRows<K, V> {
        Small(vec_deque::IntoIter<(K, V)>),
        Large(btree_map::IntoIter<K, V>),
    }
    impl<K, V> Iterator for IntoRows<K, V> {
        type Item = (K, V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next(),
                Self::Large(rows) => rows.next(),
            }
        }
    }
}

/// Entries of [`L1Map`].
pub mod l1_entry {
    use std::collections::{VecDeque, btree_map};
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    pub enum Occupied<'a, K, V> {
        Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    impl<'a, K: Ord, V> Vacant<'a, K, V> {
        #[inline(always)]
        pub fn insert(self, value: V) -> &'a mut V { match self.insert_entry(value) { Occupied::Small { map, idx } => &mut map[idx].1, Occupied::Large(entry) => entry.into_mut() } }
        pub fn insert_entry(self, value: V) -> Occupied<'a, K, V> { match self { Self::Small { map, idx, key } => { map.insert(idx, (key, value)); Occupied::Small { map, idx } } Self::Large(entry) => Occupied::Large(entry.insert_entry(value)), } }
    }
    impl<'a, K: Ord, V> Occupied<'a, K, V> {
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { map, idx } => &mut map[idx].1,
                Self::Large(entry) => entry.into_mut(),
            }
        }
        pub fn get(&self) -> &V {
            match self {
                Self::Small { map, idx } => &map.get(*idx).expect("Out of bounds access").1,
                Self::Large(entry) => entry.get(),
            }
        }
        pub fn get_mut(&mut self) -> &mut V {
            match self {
                Self::Small { map, idx } => &mut map[*idx].1,
                Self::Large(entry) => entry.get_mut(),
            }
        }
        pub fn insert(&mut self, value: V) -> V { std::mem::replace(self.get_mut(), value) }
    }
}

/// A map that keeps few rows in a sorted ring and many rows in a tree.
pub mod l1_map {
    pub use super::l1_entry::*;
    use super::l1_iter::*;
    use std::collections::{BTreeMap, VecDeque, btree_map};
    ballast! {
        kl1_map_0 kl1_map_1 kl1_map_2 kl1_map_3 kl1_map_4 kl1_map_5 kl1_map_6 kl1_map_7
        kl1_map_8 kl1_map_9 kl1_map_10 kl1_map_11 kl1_map_12 kl1_map_13 kl1_map_14 kl1_map_15
        kl1_map_16 kl1_map_17 kl1_map_18 kl1_map_19 kl1_map_20 kl1_map_21 kl1_map_22 kl1_map_23
        kl1_map_24 kl1_map_25 kl1_map_26 kl1_map_27 kl1_map_28 kl1_map_29 kl1_map_30 kl1_map_31
        kl1_map_32 kl1_map_33 kl1_map_34 kl1_map_35 kl1_map_36 kl1_map_37 kl1_map_38 kl1_map_39
    }
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> IntoIterator for L1Map<K, V> {
        type Item = (K, V);
        type IntoIter = IntoRows<K, V>;
        #[inline]
        fn into_iter(self) -> IntoRows<K, V> {
            match self {
                Self::Large(rows) => IntoRows::Large(rows.into_iter()),
                Self::Small(rows) => IntoRows::Small(rows.into_iter()),
            }
        }
    }
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Rows<'_, K, V> {
            match self {
                Self::Small(rows) => Rows::Small(rows.iter()),
                Self::Large(rows) => Rows::Large(rows.iter()),
            }
        }
        pub fn values(&self) -> impl Iterator<Item = &V> { self.iter().map(|(_, v)| v) }
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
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
        pub fn find(&self, k: &K) -> Option<&V> { match self { Self::Small(d) => { let i = position(d, k).ok()?; d.get(i).map(|(_, v)| v) } Self::Large(m) => m.get(k), } }
        pub fn len(&self) -> usize {
            match self {
                Self::Small(d) => d.len(),
                Self::Large(m) => m.len(),
            }
        }
        pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
            match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.get_mut(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.get_mut(k),
            }
        }
        #[inline]
        pub fn insert(&mut self, k: K, v: V) -> Option<V> {
            match self.entry(k) {
                Entry::Occupied(mut e) => Some(e.insert(v)),
                Entry::Vacant(e) => {
                    e.insert(v);
                    None
                }
            }
        }
        #[inline]
        pub fn remove(&mut self, k: &K) -> Option<V> {
            let old = match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.remove(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.remove(k),
            };
            self.demote(32);
            old
        }
        /// Removal by an owned key, `0x3ce5780`.
        pub fn remove_row(&mut self, k: K) -> Option<V> { self.remove(&k) }
        /// Back to a ring when a tree has become small.
        #[inline]
        fn demote(&mut self, n: usize) {
            if let Self::Large(tree) = self
                && tree.len() < n
            {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        #[inline]
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            self.demote(32);
            let position = if let Self::Small(rows) = self {
                let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
                if position.is_err() && rows.len() >= 64 {
                    *self = Self::Large(std::mem::take(rows).into_iter().collect());
                }
                Some(position)
            } else {
                None
            };
            match self {
                Self::Small(rows) => match position.expect("compact map was searched") {
                    Ok(idx) => Entry::Occupied(Occupied::Small { map: rows, idx }),
                    Err(idx) => Entry::Vacant(Vacant::Small { map: rows, idx, key }),
                },
                Self::Large(tree) => match tree.entry(key) {
                    btree_map::Entry::Vacant(entry) => Entry::Vacant(Vacant::Large(entry)),
                    btree_map::Entry::Occupied(entry) => Entry::Occupied(Occupied::Large(entry)),
                },
            }
        }
    }
}

pub mod error {
    #[repr(C, align(16))]
    pub struct Excess(pub std::mem::MaybeUninit<usize>, pub usize);
    /// 0x70 bytes; `Ok(())` is tag 0x1a2. Four tags are read off the node. The other variants only
    /// make the drop glue large enough to stay a call.
    #[repr(u16)]
    pub enum UserError {
        First = 0,
        Unknown = 0x95,
        TooMany = 0x96,
        
        A(Box<dyn Fn()>) = 0x3d,
        Wide([u128; 6]) = 0x50,
        B(String, Vec<[u64; 2]>) = 0x5a,
        C(Vec<u8>) = 0x77,
        D(String, String) = 0x94,
        E(Vec<u64>, String) = 0xb1,
        F(std::collections::BTreeMap<u64, u64>) = 0xce,
        G(Vec<String>) = 0xeb,
        H(Box<dyn Fn(u8)>, String) = 0x108,
        I(std::collections::BTreeMap<u32, String>) = 0x125,
        J(Vec<Vec<u8>>) = 0x142,
        K(String, u8, Vec<u32>) = 0x15f,
        DuplicateIp = 0x133,
        DuplicateSigner = 0x134,
        SignerRecent = 0x135,
        OtherRecent = 0x136,
        SignerIsUser = 0x137,
        Delegated = 0x144,
        Number([u8; 6], u64) = 0x154,
        Input = 0x155,
        TooLong(Excess) = 0x158,
        L(std::sync::Arc<u64>) = 0x17c,
        Last = 0x1a1,
    }
}

mod parts {
    use super::{*, error::UserError, staking::*};
    unsafe extern "Rust" {
        safe fn x_jail(s: &mut Staking, chain: Chain, a: u64, b: u64, c: u32, until: &Option<Moment>);
        safe fn x_retire(s: &mut Staking, a: u64, b: u64, c: u32, d: u64, e: u64, f: u32);
        safe fn x_active(s: &mut Staking, who: &Address) -> Result<(), UserError>;
        safe fn private_ip_users(chain: Chain) -> &'static BTreeSet<Address>;
        safe fn validate_fields(profile: Profile, allow_private: bool, previous: Option<u64>) -> Result<Profile, UserError>;
        pub safe fn may_change(s: &Staking, chain: Chain, who: Address) -> bool;
        safe fn make_gate() -> [u64; 3];
    }
    fn ensure(ok: bool, error: UserError) -> Result<(), UserError> { if ok { Ok(()) } else { Err(error) } }
    static GATE: LazyLock<[u64; 3]> = LazyLock::new(make_gate);
    #[inline]
    pub fn warm() { LazyLock::force(&GATE); }
    impl Staking {
        #[inline(never)]
        pub(crate) fn jail(&mut self, chain: Chain, who: Address, until: Option<Moment>) { let (a, b, c) = words(&who); x_jail(self, chain, a, b, c, &until) }
        #[inline(never)]
        pub(crate) fn retire(&mut self, who: Address, signer: Address) { let (a, b, c) = words(&who); let (d, e, f) = words(&signer); x_retire(self, a, b, c, d, e, f) }
        #[inline(never)]
        pub(crate) fn activate(&mut self, who: Address) -> Result<(), UserError> { x_active(self, &who) }
        #[inline(never)]
        pub(crate) fn check(&self, chain: Chain, who: &Address, p: Profile, old: Option<u64>) -> Result<Profile, UserError> {
            let p = validate_fields(p, private_ip_users(chain).contains(who), old)?;
            for (other, row) in self.profiles.iter() {
                let other = *other;
                if other == *who {
                    continue;
                }
                ensure(other != { p.signer } && *who != { row.signer }, UserError::SignerIsUser)?;
                ensure(row.ip != p.ip, UserError::DuplicateIp)?;
                ensure(row.signer != p.signer, UserError::DuplicateSigner)?;
            }
            ensure(!self.retired.contains_key(&p.signer), UserError::DuplicateSigner)?;
            Ok(p)
        }
    }
}

pub mod staking {
    use super::{*, error::UserError, parts::*};
    ballast! {
        kstaking_0 kstaking_1 kstaking_2 kstaking_3 kstaking_4 kstaking_5 kstaking_6 kstaking_7
        kstaking_8 kstaking_9 kstaking_10 kstaking_11 kstaking_12 kstaking_13 kstaking_14 kstaking_15
        kstaking_16 kstaking_17 kstaking_18 kstaking_19
    }
    #[repr(C)]
    pub struct Profile { pub name: String, pub description: String, pub commission: u64, pub ip: [u8; 4], pub signer: Address, pub closed: bool }
    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct Times { registered: Moment, changed: Moment, flag: bool }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 2],
        pub active: L1Map<Address, [u64; 2]>,     // 0x10
        b: [u64; 20],
        pub profiles: L1Map<Address, Profile>,    // 0xd0
        c: [u64; 4],
        pub delegated: L1Map<Address, [u64; 5]>,  // 0x110
        d: [u64; 23],
        pub retired: L1Map<Address, [u64; 4]>,    // 0x1e8
        d2: [u64; 16],
        pub times: L1Map<Address, Times>,         // 0x288
        e: [u64; 19],
        global: f64,                          // 0x340
        local: f64,                           // 0x348
        changed: Moment,                      // 0x350
    }
    const _: () = {
        assert!(std::mem::offset_of!(Staking, active) == 0x10);
        assert!(std::mem::offset_of!(Staking, profiles) == 0xd0);
        assert!(std::mem::offset_of!(Staking, delegated) == 0x110);
        assert!(std::mem::offset_of!(Staking, times) == 0x288);
        assert!(std::mem::offset_of!(Staking, changed) == 0x350);
        assert!(size_of::<Profile>() == 0x58);
        assert!(size_of::<Action>() == 0x68);
    };
    pub struct Register { profile: Profile, wei: u64, free: bool }
    pub enum Action {
        Register(Register),
        Change {
            ip: Option<[u8; 4]>, name: Option<String>, description: Option<String>, free: bool,
            signer: Option<Address>, closed: Option<bool>, commission: Option<u64>,
        },
        Unregister,
    }
    use super::{ba::unknown_check, texts::*};
    fn number(n: Option<u64>) -> Result<Option<u64>, UserError> {
        if let Some(n) = n && n > u64::MAX / 20 - 1 { return Err(UserError::Number([0; 6], 1)); }
        Ok(n)
    }

    impl Staking {
        fn has_stake(&self, user: &Address) -> bool { self.delegated.find(user).is_some_and(|d| d[4] != 0) }
        fn deactivate(&mut self, user: Address) { self.active.remove_row(user); }
        fn profile_of(&self, user: &Address) -> Result<&Profile, UserError> { self.profiles.get(user).ok_or(UserError::Unknown) }
        fn signer_of(&self, user: &Address) -> Result<Address, UserError> { Ok(self.profiles.get(user).ok_or(UserError::Unknown)?.signer) }
        #[unsafe(no_mangle)]
        pub fn lifecycle(&mut self, chain: Chain, now: &Moment, user: &Address, action: Action) -> Result<(), UserError> {
            warm();
            match action {
                Action::Register(r) => {
                    let Register { profile: profile0, free, .. } = r;
                    if self.profiles.len() > 999 { return Err(UserError::TooMany); }
                    let profile = self.check(chain, user, profile0, None)?;
                    self.activate(*user)?;
                    let signer = profile.signer;
                    self.profiles.insert(*user, profile);
                    self.times.insert(*user, Times { registered: *now, changed: Moment::EPOCH, flag: false });
                    if !free { self.jail(chain, signer, None); }
                }
                Action::Change { ip, name, description, free, closed, commission, signer } => {
                    let commission = number(commission).map_err(|e| e)?; // a conversion of the error, identity here
                    let old = self.profile_of(user)?;
                    let old_signer = old.signer;
                    let name = match name { Some(s) => short(s, 100)?, None => old.name.clone() };
                    let description = match description { Some(s) => short(s, 1000), None => copy(&old.description) }.map_err(|e| e)?;
                    let profile = Profile {
                        name, description,
                        ip: ip.unwrap_or(old.ip),
                        closed: closed.unwrap_or(old.closed),
                        commission: commission.unwrap_or(old.commission),
                        signer: signer.unwrap_or(old_signer),
                    };
                    let before = old.commission;
                    let profile = self.check(chain, user, profile, Some(before))?;
                    if profile.signer != old_signer && !may_change(self, chain, *user) {
                        return Err(UserError::Input);
                    }
                    if ip.is_some() || signer.is_some() {
                        let Some(times) = self.times.get_mut(user) else { return Err(UserError::Input) };
                        if times.changed.after(self.local) > *now { return Err(UserError::SignerRecent); }
                        if self.changed.after(self.global) > *now { return Err(UserError::OtherRecent); }
                        times.changed = *now;
                        self.changed = *now;
                    }
                    let new_signer = profile.signer;
                    self.profiles.insert(*user, profile);
                    if ip.is_some() && !free { self.jail(chain, new_signer, None); }
                    if new_signer != old_signer { self.retire(*user, old_signer); }
                }
                Action::Unregister => {
                    if unknown_check(0) { return Err(UserError::Input); } if self.has_stake(user) { return Err(UserError::Delegated); }
                    let signer = self.signer_of(user)?;
                    self.deactivate(*user);
                    self.profiles.remove(user);
                    self.times.remove(user);
                    self.retire(*user, signer);
                }
            }
            Ok(())
        }
    }
}
pub mod texts {
    use super::error::UserError;
    pub fn copy(s: &String) -> Result<String, UserError> { Ok(s.clone()) }
    pub fn short(s: String, max: usize) -> Result<String, UserError> {
        if s.len() > max { Err(UserError::TooLong(super::error::Excess(std::mem::MaybeUninit::uninit(), s.len()))) } else { Ok(s) }
    }
}
/// Scaffolding: other users of the shared map code.
pub mod users {
    use super::{*, staking::*};
    #[unsafe(no_mangle)]
    pub fn u1(s: &mut Staking, a: &Address, p: Profile, q: Profile) -> usize {
        s.profiles.insert(*a, p);
        let n = s.times.get_mut(a).is_some() as usize;
        s.profiles.insert(*a, q);
        n
    }
    #[unsafe(no_mangle)]
    pub fn u2(s: &mut Staking, a: &Address) {
        s.active.remove(a);
        s.active.remove(a);
    }
}
/// Scaffolding: second users of the std code that the node keeps as calls.
pub mod std_users {
    use super::{*, staking::*};
    use std::collections::{VecDeque, btree_map::Entry};
    type Tree<V> = BTreeMap<Address, V>;
    type Ring<V> = VecDeque<(Address, V)>;
    macro_rules! both { ($($t:ident: $a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident;)*) => { $(
        #[unsafe(no_mangle)] pub fn $a(m: &mut Tree<$t>, k: &Address) -> Option<$t> { m.remove(k) }
        #[unsafe(no_mangle)] pub fn $b(m: &mut Ring<$t>, i: usize) -> Option<(Address, $t)> { m.remove(i) }
        #[unsafe(no_mangle)] pub fn $c(m: Tree<$t>) -> Vec<(Address, $t)> { m.into_iter().collect() }
        #[unsafe(no_mangle)] pub fn $d(m: Ring<$t>) -> Tree<$t> { m.into_iter().collect() }
        #[unsafe(no_mangle)] pub fn $e(m: &mut Ring<$t>, i: usize, v: (Address, $t)) { m.insert(i, v) }
        #[unsafe(no_mangle)] pub fn $f(m: &mut Tree<$t>, k: Address, v: $t) {
            if let Entry::Vacant(e) = m.entry(k) { e.insert_entry(v); }
        }
        #[unsafe(no_mangle)] pub fn $g(m: Tree<$t>, n: Tree<$t>) { drop(m); drop(n) }
        #[unsafe(no_mangle)] pub fn $h(m: &mut Tree<$t>, k: Address) {
            if let Entry::Occupied(e) = m.entry(k) { e.remove_entry(); }
        }
    )* } }
    both! {
        Profile: pa pb pc pd pe pf pg ph;
        Times: ta tb tc td te tf tg th;
    }
}
/// Scaffolding: other element types, so that the sort, `Vec` and `VecDeque` code get codegen units
/// of their own.
pub mod sorts {
    macro_rules! sort { ($($name:ident $words:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut Vec<[u64; $words]>) { v.sort_by_key(|x| (x[0] ^ $words, x[$words % 3])); }
    )* } }
    sort! {
        s3 3 s4 4 s5 5 s6 6
    }
}
pub mod vecs {
    macro_rules! vecs { ($($name:ident $n:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(mut v: Vec<[u16; $n]>, k: [u16; $n]) {
            v.push(k);
            v.shrink_to_fit();
        }
    )* } }
    vecs! {
        vec0 33 vec1 34 vec2 35 vec3 36 vec4 37 vec5 38 vec6 39 vec7 40 vec8 41 vec9 42
        vec10 43 vec11 44 vec12 45 vec13 46 vec14 47
    }
}
pub mod ba {
    /// Placeholder. The node calls something at the start of `Unregister` whose tested result becomes
    /// a constant after import; no instruction of it is left, so what it is stays unknown.
    pub fn unknown_check(n: usize) -> bool {
        let mut hit = false;
        for i in 0..n {
            ba_2(i as u64);
            hit ^= std::hint::black_box(i ^ 2) > 2;
            ba_3(i as u64);
            hit ^= std::hint::black_box(i ^ 3) > 3;
            ba_4(i as u64);
            hit ^= std::hint::black_box(i ^ 4) > 4;
        }
        hit
    }
    #[unsafe(no_mangle)]
    pub fn unknown_check_user(n: usize) -> bool { unknown_check(n) ^ unknown_check(n + 1) }
    ballast! {
        ba_0 ba_1 ba_2 ba_3 ba_4 ba_5 ba_6 ba_7
        ba_8 ba_9 ba_10 ba_11 ba_12 ba_13 ba_14 ba_15
        ba_16 ba_17 ba_18 ba_19
    }
}
pub mod deq {
    use std::collections::VecDeque;
    macro_rules! deq { ($($name:ident $n:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut VecDeque<[u16; $n]>, k: [u16; $n]) -> bool {
            v.push_back(k);
            v.shrink_to_fit();
            v.make_contiguous();
            v.truncate(3);
            v.binary_search(&k).is_ok()
        }
    )* } }
    deq! {
        deq0 33 deq1 34 deq2 35 deq3 36 deq4 37 deq5 38 deq6 39 deq7 40 deq8 41 deq9 42
        deq10 43 deq11 44 deq12 45 deq13 46 deq14 47 deq15 48 deq16 49 deq17 50 deq18 51 deq19 52
        deq20 53 deq21 54 deq22 55 deq23 56 deq24 57
    }
}
