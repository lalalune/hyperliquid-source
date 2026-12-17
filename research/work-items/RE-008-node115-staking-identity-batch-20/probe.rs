//! One node #115 function from `l1/src/staking.rs`: delegate to a validator or
//! undelegate from it. Names are ours. "Contract" marks a stand-in for a routine
//! this packet does not match.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
pub mod time {
    use std::num::NonZeroI32;
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Date(NonZeroI32);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Time {
        secs: u32,
        frac: u32,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Moment {
        date: Date,
        time: Time,
    }
}
/// The node's map: a sorted ring while small, a B-tree once large. Method forms
/// follow RE-001-node115-alt-l1map-rows.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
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
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    impl<K: Ord, V> L1Map<K, V> {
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
                Self::Small(d) => match position(d, k) {
                    Ok(i) => d.get(i).map(|(_, v)| v),
                    Err(_) => None,
                },
                Self::Large(m) => m.get(k),
            }
        }
        #[inline]
        pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
            match self {
                Self::Small(d) => match position(d, k) {
                    Ok(i) => d.get_mut(i).map(|(_, v)| v),
                    Err(_) => None,
                },
                Self::Large(m) => m.get_mut(k),
            }
        }
    }
}
pub mod wei {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
    impl Wei {
        pub fn minus(self, o: Wei) -> Wei {
            Wei(self.0.saturating_sub(o.0))
        }
    }
}
/// The wei a user has waiting to leave. It is a module of its own because the node
/// inlined this lookup before its other ones.
pub mod queue {
    use super::{Address, l1_map::L1Map, wei::Wei};
    pub struct Pending {
        pub wei: Wei,
        pub count: u64,
    }
    pub fn held(m: &L1Map<Address, Pending>, user: Address) -> Wei {
        m.get(&user).map_or(Wei(0), |p| p.wei)
    }
}
pub mod staking {
    use super::{
        Address,
        l1_map::{Entry, L1Map, Vacant},
        queue::{Pending, held},
        time::Moment,
        wei::Wei,
    };
    use std::hint::black_box;
    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        NoProfile = 0x95,
        NoEpoch = 0x9b,
        Disabled = 0x10c,
        Last = 0x1a1,
    }
    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub enum Chain {
        Local,
        Sandbox,
        Testnet,
        Mainnet,
    }
    #[derive(Clone, Copy)]
    pub enum Op {
        Undelegate(Rule),
        Delegate(bool),
    }
    #[repr(C)]
    pub struct Request {
        op: Op,
        wei: Wei,
        now: Moment,
        user: Address,
        validator: Address,
        chain: Chain,
    }
    /// The node refuses on `disabled == 1`; the byte's type is unknown.
    #[repr(C)]
    pub struct Profile {
        a: [u64; 10],
        disabled: u8,
    }
    #[repr(C)]
    pub struct Runtime {
        a: [u32; 6],
        disabled: bool,
    }
    pub struct Account {
        wei: Wei,
        locked_until: Option<Moment>,
    }
    pub struct Delegation {
        locked_until: Moment,
        wei: Wei,
    }
    pub struct Epochs([u64; 7]);
    #[repr(C)]
    pub struct Delegations {
        by_user: L1Map<Address, L1Map<Address, Delegation>>,
        b: [u64; 4],
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 2],
        active: L1Map<Address, Pending>,
        b: [u64; 3],
        epochs: Epochs,
        epoch: u64,
        c: [u64; 9],
        profiles: L1Map<Address, Profile>,
        delegations: Delegations,
        d: [u64; 31],
        accounts: L1Map<Address, Account>,
        e: [u64; 4],
        pending: L1Map<Address, Pending>,
        runtime: L1Map<Address, Runtime>,
        f: [u64; 12],
        min_self: Wei,
    }
    pub struct Delegate<'a> {
        chain: Chain,
        user: Address,
        validator: Address,
        wei: Wei,
        now: Moment,
        epoch: u64,
        keep_lock: bool,
        balance: Wei,
        account: Entry<'a, Address, Account>,
    }
    pub struct Undelegate<'a> {
        user: Address,
        validator: Address,
        wei: Wei,
        now: Moment,
        epoch: u64,
        rule: Rule,
        account: Entry<'a, Address, Account>,
    }
    #[derive(Clone, Copy)]
    pub enum Rule {
        Checked { min_left: Wei },
        Unchecked,
    }
    impl L1Map<Address, Account> {
        /// Contract.
        #[inline(never)]
        fn account_entry(&mut self, key: Address) -> Entry<'_, Address, Account> {
            black_box(&mut *self);
            match self {
                L1Map::Small(map) => Entry::Vacant(Vacant::Small { idx: black_box(map.len()), map, key }),
                L1Map::Large(_) => loop {
                    black_box(0);
                },
            }
        }
    }
    /// Contract.
    #[inline(never)]
    fn delegations_of<'a>(
        m: &'a L1Map<Address, L1Map<Address, Delegation>>,
        k: &Address,
    ) -> Option<&'a L1Map<Address, Delegation>> {
        black_box((*k, 7));
        black_box(match m {
            L1Map::Small(d) => d.front().map(|(_, v)| v),
            _ => None,
        })
    }
    /// Contract.
    #[inline(never)]
    fn delegation_to<'a>(m: &'a L1Map<Address, Delegation>, k: &Address) -> Option<&'a Delegation> {
        black_box((*k, 9));
        black_box(match m {
            L1Map::Small(d) => d.front().map(|(_, v)| v),
            _ => None,
        })
    }
    impl Epochs {
        /// Contract.
        #[inline(never)]
        fn get(&self, i: u64) -> Option<&u64> {
            black_box((self, i));
            black_box(Some(&self.0[0]))
        }
    }
    impl Delegations {
        /// Contract.
        #[inline(never)]
        fn delegate(&mut self, r: Delegate<'_>) -> Result<(), UserError> {
            black_box(r);
            black_box(self);
            black_box(Ok(()))
        }
        /// Contract.
        #[inline(never)]
        fn undelegate(&mut self, r: Undelegate<'_>) -> Result<(), UserError> {
            black_box(r);
            black_box(self);
            black_box(Ok(()))
        }
    }
    impl Staking {
        /// Contract.
        #[inline(never)]
        fn add_stake(&mut self, mut v: Address, w: Wei) {
            black_box(&mut v);
            black_box((self, w));
        }
        /// Contract.
        #[inline(never)]
        fn remove_stake(&mut self, mut v: Address, w: Wei) {
            black_box((&mut v, 1));
            black_box((self, w, 1));
        }
        fn liquid(&self, user: Address) -> Wei {
            self.accounts.get(&user).map_or(Wei(0), |a| a.wei)
        }
        fn free(&self, user: Address) -> Wei {
            let liquid = self.liquid(user);
            liquid.minus(held(&self.pending, user))
        }
        /// Both refusals for a missing validator leave through one exit.
        #[unsafe(no_mangle)]
        pub fn change_delegation(&mut self, request: &Request) -> Result<(), UserError> {
            let Request { chain, user, validator, wei, op, now } = *request;
            'no_profile: {
                if !self.active.contains_key(&{ validator }) {
                    break 'no_profile;
                }
                let Some(&epoch) = self.epochs.get(self.epoch) else { return Err(UserError::NoEpoch) };
                match op {
                    Op::Delegate(keep_lock) => {
                        if !keep_lock && self.profiles.get(&validator).map_or(false, |p| p.disabled == 1) {
                            return Err(UserError::Disabled);
                        }
                        let Some(row) = self.runtime.get(&validator) else { break 'no_profile };
                        if row.disabled {
                            return Err(UserError::Disabled);
                        }
                        let balance = self.free(user);
                        let account = self.accounts.account_entry(user);
                        self.delegations.delegate(Delegate {
                            account,
                            chain,
                            user,
                            validator,
                            wei,
                            now,
                            epoch,
                            keep_lock,
                            balance,
                        })?;
                        self.add_stake(validator, wei);
                    }
                    Op::Undelegate(rule) => {
                        let account = self.accounts.account_entry(user);
                        self.delegations.undelegate(Undelegate {
                            account,
                            user,
                            validator,
                            wei,
                            now,
                            epoch,
                            rule,
                        })?;
                        self.remove_stake(validator, wei);
                        if user == { validator }
                            && let Some(row) = self.runtime.get_mut(&validator)
                        {
                            let enough = delegations_of(&self.delegations.by_user, &user)
                                .and_then(|m| delegation_to(m, &validator))
                                .is_some_and(|d| d.wei >= self.min_self);
                            if !enough {
                                row.disabled = true;
                            }
                        }
                    }
                }
                return Ok(());
            }
            Err(UserError::NoProfile)
        }
    }
}
