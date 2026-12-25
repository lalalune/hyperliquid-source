//! CStaking validator lifecycle action of node #115, 0x3c3d480, with the bodies of 0x3c3a700, 0x3c35a10 and 0x3c36ba0 instead of stubs.
#![allow(dead_code, improper_ctypes)]
use base::L1Map;
use std::sync::LazyLock;
use std::collections::BTreeSet;
pub struct Row72(pub [u64; 9]);

pub mod jem {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
        fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
        fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }
    pub struct Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l.align(), l.size());
            unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
        }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
        #[inline]
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            let f = flags(l.align(), n);
            unsafe { if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) } }
        }
    }
    #[global_allocator]
    static A: Jem = Jem;
}


#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { day: std::num::NonZeroI32, seconds: u32, nanos: u32 }
pub static UNSET: Time = Time { day: std::num::NonZeroI32::new(0xf6401a).unwrap(), seconds: 0, nanos: 0 };
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Wei(u64);

#[repr(u16)]
pub enum Error {
    Text(String) = 0, Pair(String, String) = 1, Wide(Wide) = 2, List(Vec<String>) = 3,
    Stake = 0x144, AmountRange { pad: [u16; 3], n: u64 } = 0x154, Signer = 0x155, TooLong { a: usize, b: std::mem::MaybeUninit<u64>, len: usize } = 0x158,
    TooMany = 0x96, Missing = 0x95, DuplicateIp = 0x133, DuplicateSigner = 0x134, SignerIsUser = 0x137, SignerCooldown = 0x135, GlobalCooldown = 0x136, Last = 0x1a1,
}
#[derive(Clone, Copy)] #[repr(C, align(16))] pub struct Wide([u8; 0x60]);

#[derive(Clone)]
#[repr(C)]
pub struct Profile { name: String, description: String, commission_bps: u64, ip: [u8; 4], signer: Address, delegations_disabled: bool }
const _: () = assert!(std::mem::size_of::<Profile>() == 0x58 && std::mem::offset_of!(Profile, signer) == 0x3c && std::mem::size_of::<Error>() == 0x70);

#[repr(C)] pub struct Register { profile: Profile, amount: Wei, unjailed: bool }
#[repr(C)] pub struct Change { commission_bps: Option<u64>, name: Option<String>, description: Option<String>, ip: Option<[u8; 4]>, unjailed: bool, signer: Option<Address>, delegations_disabled: Option<bool> }
pub enum Action { Register(Register), Change(Change), Unregister }

#[derive(Clone, Copy)]
pub struct Changed { registered: Time, last_change: Time, flag: bool }
pub struct EpochMinStake { current: Wei, epoch_min: Wei, last_epoch: u64 }
pub struct Delegations { rows: L1Map<Address, EpochMinStake>, total: u64 }
pub struct Retired { round: u64, owner: Address }

#[repr(C)]
pub struct CStaking {
    a: [u64; 2],
    active: L1Map<Address, [u64; 4]>,  // 0x10
    b: [u64; 3],
    history: L1Map<u64, Row72>, // 0x48
    b1: [u64; 13],
    profiles: L1Map<Address, Profile>, // 0xd0
    c: [u64; 4],
    delegations: L1Map<Address, Delegations>, // 0x110
    d: [u64; 10],
    jailed: BTreeSet<Address>, // 0x180
    d1: [u64; 2],
    until: L1Map<Address, Time>, // 0x1a8
    d2: [u64; 4],
    retired: L1Map<Address, Retired>, // 0x1e8
    d3: [u64; 16],
    changes: L1Map<Address, Changed>, // 0x288
    e: [u64; 19],
    global_seconds: f64, // 0x340
    signer_seconds: f64, // 0x348
    last_change: Time,   // 0x350
}
const _: () = assert!(std::mem::offset_of!(CStaking, profiles) == 0xd0 && std::mem::offset_of!(CStaking, delegations) == 0x110
    && std::mem::offset_of!(CStaking, jailed) == 0x180 && std::mem::offset_of!(CStaking, history) == 0x48 && std::mem::offset_of!(CStaking, until) == 0x1a8 && std::mem::offset_of!(CStaking, retired) == 0x1e8 && std::mem::offset_of!(CStaking, changes) == 0x288 && std::mem::offset_of!(CStaking, last_change) == 0x350);

unsafe extern "Rust" {
    fn permitted(state: &CStaking, chain: u8, user: Address) -> bool;
    fn add_seconds(t: &Time, secs: f64) -> Time;
    fn x_unlist(m: &mut L1Map<Address, [u64; 4]>, user: Address) -> Option<[u64; 4]>;
    fn x_activate(s: &mut CStaking, user: Address) -> Result<(), Error>;
    safe fn private_ip_users(chain: u8) -> &'static BTreeSet<Address>;
    safe fn private_users(chain: u8) -> &'static LazyLock<BTreeSet<Address>>;
    safe fn validate_fields(profile: Profile, allow_private: bool, previous: Option<u64>) -> Result<Profile, Error>;
}
static LOCAL: LazyLock<BTreeSet<Address>> = LazyLock::new(|| std::hint::black_box(BTreeSet::new()));
#[inline] fn protected(chain: u8) -> &'static BTreeSet<Address> {
    if chain == 3 { &LOCAL } else { unsafe { &*(private_users(chain) as *const _ as *const BTreeSet<Address>) } }
}
#[inline] fn ensure(ok: bool, error: Error) -> Result<(), Error> { if ok { Ok(()) } else { Err(error) } }
impl CStaking {
     fn checked(&self, chain: u8, user: &Address, profile: Profile, old: Option<u64>) -> Result<Profile, Error> {
        let profile = validate_fields(profile, private_ip_users(chain).contains(user), old)?;
        for (other, row) in self.profiles.iter() {
            let other = *other;
            if other == *user { continue; }
            ensure(other != { profile.signer } && *user != { row.signer }, Error::SignerIsUser)?;
            ensure(row.ip != profile.ip, Error::DuplicateIp)?;
            ensure(row.signer != profile.signer, Error::DuplicateSigner)?;
        }
        ensure(!self.retired.contains_key(&profile.signer), Error::DuplicateSigner)?;
        Ok(profile)
    }
     fn jail(&mut self, chain: u8, signer: Address, until: Option<Time>) {
        let user = protected(chain).iter().find(|u| self.signer_of(u).is_ok_and(|s| s == signer)).copied();
        if let Some(user) = user { if !unsafe { permitted(self, chain, user) } { return; } }
        let _ = cached_arguments();
        self.jailed.insert(signer);
        if let Some(until) = until {
            let row = self.until.entry(signer).or_insert(until);
            if until > *row { *row = until }
        }
    }
     fn retire(&mut self, owner: Address, signer: Address) {
        let round = self.history.last().map(|(k, _)| *k).unwrap_or(0);
        let _ = cached_arguments();
        self.jailed.insert(signer);
        self.retired.insert(signer, Retired { round, owner });
    }
}
mod callees {
    use super::*;
    #[inline(never)] pub(crate) fn unlist(m: &mut L1Map<Address, [u64; 4]>, user: Address) -> Option<[u64; 4]> { unsafe { x_unlist(m, user) } }
    impl CStaking {
        #[inline(never)] pub(crate) fn activate(&mut self, user: Address) -> Result<(), Error> { unsafe { x_activate(self, user) } }
    }
}

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());
#[inline]
fn cached_arguments() -> &'static str { &ARGUMENTS }

const NAME_LIMIT: usize = 100;
const DESCRIPTION_LIMIT: usize = 1000;
const MAX_BPS: u64 = u64::MAX / 20 - 1;

#[inline]
fn bounded(text: String, limit: usize) -> Result<String, Error> {
    if text.len() <= limit { Ok(text) } else { Err(Error::TooLong { a: text.capacity(), b: std::mem::MaybeUninit::uninit(), len: text.len() }) }
}

impl CStaking {
    #[inline]
    fn profile(&self, user: &Address) -> Result<&Profile, Error> { self.profiles.get(user).ok_or(Error::Missing) }
    #[inline]
    fn signer_of(&self, user: &Address) -> Result<Address, Error> { Ok(self.profiles.get(user).ok_or(Error::Missing)?.signer) }
    #[unsafe(no_mangle)]
    pub fn lifecycle(&mut self, chain: u8, now: &Time, user: &Address, action: Action) -> Result<(), Error> {
        let _ = cached_arguments();
        match action {
            Action::Register(Register { profile, amount: _, unjailed }) => {
                if self.profiles.len() >= 1000 { return Err(Error::TooMany); }
                let profile = self.checked(chain, user, profile, None)?;
                self.activate(*user)?;
                let signer = profile.signer;
                self.profiles.insert(*user, profile);
                self.changes.insert(*user, Changed { registered: *now, last_change: UNSET, flag: false });
                if !unjailed { self.jail(chain, signer, None); }
            }
            Action::Change(Change { ip, name, description, unjailed, delegations_disabled, commission_bps, signer }) => {
                if let Some(bps) = commission_bps && bps > 0xccccccccccccccb { return Err(Error::AmountRange { pad: [0; 3], n: 1 }); }
                let old = self.profiles.get(user).ok_or(Error::Missing)?;
                let old_signer = old.signer;
                let name = match name { Some(x) => bounded(x, NAME_LIMIT)?, None => old.name.clone() };
                let description = match description { Some(x) => bounded(x, DESCRIPTION_LIMIT)?, None => old.description.clone() };
                let new = Profile {
                    name, description,
                    commission_bps: commission_bps.unwrap_or(old.commission_bps),
                    ip: ip.unwrap_or(old.ip),
                    signer: *signer.as_ref().unwrap_or(&old_signer),
                    delegations_disabled: delegations_disabled.unwrap_or(old.delegations_disabled),
                };
                let old_bps = old.commission_bps;
                let new = self.checked(chain, user, new, Some(old_bps))?;
                if new.signer != old_signer && !unsafe { permitted(self, chain, *user) } { return Err(Error::Signer); }
                if signer.is_some() || ip.is_some() {
                    let Some(row) = self.changes.get_mut(user) else { return Err(Error::Signer) };
                    if unsafe { add_seconds(&{ row.last_change }, self.signer_seconds) } > *now { return Err(Error::SignerCooldown); }
                    if unsafe { add_seconds(&{ self.last_change }, self.global_seconds) } > *now { return Err(Error::GlobalCooldown); }
                    row.last_change = *now;
                    self.last_change = *now;
                }
                let new_signer = new.signer;
                self.profiles.insert(*user, new);
                if ip.is_some() && !unjailed { self.jail(chain, new_signer, None); }
                if new_signer != old_signer { self.retire(*user, old_signer); }
            }
            Action::Unregister => {
                if let Some(row) = self.delegations.get(user) && row.total != 0 { return Err(Error::Stake); }
                let signer = self.signer_of(user)?;
                callees::unlist(&mut self.active, *user);
                self.profiles.remove(user);
                self.changes.remove(user);
                self.retire(*user, signer);
            }
        }
        Ok(())
    }
}
pub mod users {
    use super::*;
    #[inline(never)] pub fn er(e: Error) { drop(e) }
    #[inline(never)] pub fn pr(e: Profile) { drop(e) }
    #[inline(never)] pub fn i1(m: &mut L1Map<Address, Profile>, k: Address, v: Profile) -> Option<Profile> { m.insert(k, v) }
    #[inline(never)] pub fn gm<'a>(m: &'a mut L1Map<Address, Changed>, k: &Address) -> Option<&'a mut Changed> { m.get_mut(k) }
    #[inline(never)] pub fn br(m: &mut std::collections::BTreeMap<Address, Changed>, k: &Address) -> Option<Changed> { m.remove(k) }
}
pub fn retain() {
    use std::hint::black_box as b;
    b(CStaking::lifecycle as *const ()); b(users::er as *const ()); b(users::pr as *const ()); b(users::i1 as *const ()); b(users::gm as *const ()); b(users::br as *const ());
}
