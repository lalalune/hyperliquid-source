//! Model of Exchange::approve_agent in node #115 (MIT). Names are inferred.
mod err;
use chrono::NaiveDateTime as DT;
pub use err::E;
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);
impl std::hash::Hash for Address {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
impl Address {
    pub fn zero() -> Self { Address([0; 20]) }
}

pub struct AddressMap<V>(IndexMap<Address, V>);
impl<V> AddressMap<V> {
    #[inline]
    pub fn contains(&self, user: Address) -> bool { self.0.contains_key(&user) }
    #[inline]
    pub fn get(&self, user: &Address) -> Option<&V> {
        let user = *user;
        self.0.get(&user)
    }
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum L1Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            L1Map::Small(rows) => L1Iter::Small(rows.iter()),
            L1Map::Large(rows) => L1Iter::Large(rows.iter()),
        }
    }
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1Iter::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            L1Iter::Large(rows) => rows.next(),
        }
    }
}

pub struct MainAgent { pub until: Option<DT>, pub address: Address }
pub struct ExtraAgent { pub name: String, pub until: Option<DT>, pub address: Address }
#[repr(C)]
pub struct Tracker { main: [u64; 36], pub pending: IndexMap<Address, BTreeSet<(Address, DT)>> }
#[repr(C)]
pub struct SubAccount { pub name: String, pub address: Address, id: [u32; 5] }
#[repr(C)]
pub struct Vault { a: [u64; 4], pub name: String, b: [u64; 13], pub leader: Address, pub closed: bool }
pub struct UserState([u64; 15]);
pub struct SpotState([u64; 10]);
#[repr(C)]
pub struct Dex { a: [u64; 12], pub users: AddressMap<UserState>, b: [u64; 141] }
#[repr(C)]
pub struct Config { pub privileged: BTreeSet<Address>, x: [u64; 8] }

extern "Rust" {
    fn chain_config(chain: u8) -> &'static Config;
    fn user_volume(volumes: &[u64; 8], total: u64, user: Address) -> u64;
    fn approve_main(t: &mut Tracker, user: Address, now: DT, next: MainAgent) -> Result<(), E>;
    fn erase_extra(t: &mut Tracker, user: Address, now: DT, name: &str) -> Result<(), E>;
    fn approve_extra(t: &mut Tracker, user: Address, now: DT, next: ExtraAgent, bonus: usize) -> Result<(), E>;
}

impl Tracker {
    #[inline(always)]
    fn approve_main(&mut self, user: &Address, now: DT, next: MainAgent) -> Result<(), E> { unsafe { approve_main(self, *user, now, next) } }
    #[inline(always)]
    fn erase_extra(&mut self, user: &Address, now: DT, name: &str) -> Result<(), E> { unsafe { erase_extra(self, *user, now, name) } }
    #[inline(always)]
    fn approve_extra(&mut self, user: &Address, now: DT, next: ExtraAgent, bonus: usize) -> Result<(), E> { unsafe { approve_extra(self, *user, now, next, bonus) } }
}

/// The two states differ by one 0xb70-byte block before the account tables.
pub type Timed = ();
pub type Recording = [u64; 0x16e];

#[repr(C)]
pub struct Exchange<S> {
    p0: [u8; 0x60],
    now: DT,
    p1: [u8; 0x3f0 - 0x6c],
    spot: AddressMap<SpotState>,
    p2: [u8; 0x7c0 - 0x3f0 - 0x48],
    extra: S,
    dexes: Vec<Dex>,
    p3: [u8; 0x1588 - 0x1330 - 0x18],
    vaults: L1Map<Address, Vault>,
    p4: [u8; 0x170a - 0x1588 - 0x20],
    chain: u8,
    p5: [u8; 0x4660 - 0x170b],
    tracker: Tracker,
    subs: AddressMap<Vec<SubAccount>>,
    volumes: [u64; 8],
}
const _: () = {
    use std::mem::{offset_of as at, size_of};
    assert!(size_of::<Recording>() == 0xb70);
    assert!(at!(Exchange<Timed>, spot) == 0x3f0 && at!(Exchange<Recording>, spot) == 0x3f0);
    assert!(at!(Exchange<Timed>, dexes) == 0x7c0 && at!(Exchange<Recording>, dexes) == 0x1330);
    assert!(at!(Exchange<Timed>, vaults) == 0xa18 && at!(Exchange<Recording>, vaults) == 0x1588);
    assert!(at!(Exchange<Timed>, chain) == 0xb9a && at!(Exchange<Recording>, chain) == 0x170a);
    assert!(at!(Exchange<Timed>, tracker) == 0x3af0 && at!(Exchange<Recording>, tracker) == 0x4660);
    assert!(at!(Exchange<Timed>, subs) == 0x3c58 && at!(Exchange<Recording>, subs) == 0x47c8);
    assert!(size_of::<Dex>() == 0x510 && size_of::<(Address, Vault)>() == 0xd0);
    assert!(at!(Vault, leader) == 0xa0 && at!(Vault, closed) == 0xb4 && size_of::<SubAccount>() == 0x40);
};

/// The open vaults `user` leads.
#[inline(always)]
fn open_vaults(vaults: &L1Map<Address, Vault>, user: Address) -> Vec<(String, Address)> {
    vaults.iter().filter_map(|(a, v)| if v.leader == user && !v.closed { Some((v.name.clone(), *a)) } else { None }).collect()
}

impl<S> Exchange<S> {
    #[inline]
    fn volume(&self, user: Address, total: u64) -> u64 { unsafe { user_volume(&self.volumes, total, user) } }
    #[inline(always)]
    fn sub_accounts(&self, user: &Address) -> Option<&Vec<SubAccount>> { self.subs.0.get(&{ *user }) }
    #[inline(always)]
    fn volume_with_subs(&self, user: &Address) -> u64 {
        std::iter::once(*user)
            .chain(self.sub_accounts(user).into_iter().flatten().map(|s| s.address))
            .fold(0, |total, user| self.volume(user, total))
    }
    #[inline(never)]
    pub fn approve_agent(&mut self, user: &Address, agent: &Address, name: Option<String>, until: Option<DT>) -> Result<(), E> {
        if *agent != Address::zero()
            && (self.dexes.iter().any(|d| d.users.contains(*agent)) || self.spot.contains(*agent))
        {
            return Err(E::V85);
        }
        if let Some(until) = until {
            if until < support::add_seconds(&self.now, 6.0) || until > support::add_seconds(&self.now, 15552000.0) {
                return Err(E::V88);
            }
        }
        if self.tracker.pending.contains_key(user) {
            return Err(E::V371);
        }
        match name {
            None => {
                self.tracker.approve_main(user, self.now, MainAgent { until, address: *agent })?
            }
            Some(name) => {
                if *agent == Address::zero() {
                    self.tracker.erase_extra(user, self.now, &name)?;
                } else {
                    let bonus = if unsafe { chain_config(self.chain) }.privileged.contains(user) {
                        10
                    } else {
                        let volume = self.volume_with_subs(user);
                        if volume < 10_000_000 { 0 } else { 10 + (volume / 10_000_000_000).min(70) as usize }
                    };
                    self.tracker.approve_extra(user, self.now, ExtraAgent { name, until, address: *agent }, bonus)?;
                }
            }
        }
        for _ in open_vaults(&self.vaults, *user) {}
        Ok(())
    }
}

pub type Approve<S> = fn(&mut Exchange<S>, &Address, &Address, Option<String>, Option<DT>) -> Result<(), E>;
#[no_mangle]
pub static APPROVE_TIMED: Approve<Timed> = Exchange::<Timed>::approve_agent;
#[no_mangle]
pub static APPROVE_RECORDING: Approve<Recording> = Exchange::<Recording>::approve_agent;

/// Other users of the account tables keep their table probes out of line, as in the node.
fn table<V>(map: &mut AddressMap<V>, user: Address, row: V) {
    if let indexmap::map::Entry::Occupied(mut e) = map.0.entry(user) {
        black_box(e.get_mut());
        map.0.swap_remove(&user);
    } else {
        map.0.insert(user, row);
    }
}
#[no_mangle]
pub fn users(a: &mut AddressMap<SpotState>, b: &mut AddressMap<UserState>, u: &Address) {
    table(a, *u, SpotState([0; 10]));
    table(b, *u, UserState([0; 15]));
}
#[no_mangle]
pub fn vault_rows(a: &BTreeMap<Address, Vault>, b: &BTreeMap<Address, Vault>) {
    for r in a { black_box(r.0); }
    for r in b { black_box(r.1); }
}
#[no_mangle]
pub fn sub_users(a: &AddressMap<Vec<SubAccount>>, u: &Address) { black_box(a.get(u).is_some()); }

/// Stand-ins for the node's other modules. They only fill codegen units, so that this module's unit takes in
/// the `Vec` one while units are merged, as it does in a crate the size of the node's.
macro_rules! filler {
    ($($m:ident $rows:tt)*) => { $(pub mod $m {
        #[no_mangle]
        #[inline(never)]
        pub fn $m(x: &mut [u64; 64]) { filler!(@8 x $rows); }
    })* };
    (@8 $x:ident ($($i:literal)*)) => { $(filler!(@row $x $i);)* };
    (@row $x:ident $i:literal) => {
        filler!(@op $x $i 8 16); filler!(@op $x $i 9 17); filler!(@op $x $i 10 18); filler!(@op $x $i 11 19);
        filler!(@op $x $i 12 20); filler!(@op $x $i 13 21); filler!(@op $x $i 14 22); filler!(@op $x $i 15 23);
        filler!(@op $x $i 24 32); filler!(@op $x $i 25 33); filler!(@op $x $i 26 34); filler!(@op $x $i 27 35);
        filler!(@op $x $i 28 36); filler!(@op $x $i 29 37); filler!(@op $x $i 30 38); filler!(@op $x $i 31 39);
    };
    (@op $x:ident $i:literal $j:literal $k:literal) => { $x[$k + $i] = $x[$j + $i].rotate_left($i) ^ $x[$i]; };
}
filler!(fill0 (0)
    fill1 (0)
    fill2 (0 1 2 3 4 5 6 7 0 1 2)
    fill3 (0 1 2 3 4 5 6 7 0 1 2));
