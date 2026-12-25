//! CStaking validator lifecycle action of node #115, 0x3c3d480..0x3c3f412.
#![allow(dead_code, improper_ctypes)]
use base::L1Map;
use std::sync::LazyLock;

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
    TooMany = 0x96, Missing = 0x95, SignerCooldown = 0x135, GlobalCooldown = 0x136, Last = 0x1a1,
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
    b: [u64; 20],
    profiles: L1Map<Address, Profile>, // 0xd0
    c: [u64; 4],
    delegations: L1Map<Address, Delegations>, // 0x110
    d: [u64; 43],
    changes: L1Map<Address, Changed>, // 0x288
    e: [u64; 19],
    global_seconds: f64, // 0x340
    signer_seconds: f64, // 0x348
    last_change: Time,   // 0x350
}
const _: () = assert!(std::mem::offset_of!(CStaking, profiles) == 0xd0 && std::mem::offset_of!(CStaking, delegations) == 0x110
    && std::mem::offset_of!(CStaking, changes) == 0x288 && std::mem::offset_of!(CStaking, last_change) == 0x350);

unsafe extern "Rust" {
    fn permitted(state: &CStaking, chain: u8, user: Address) -> bool;
    fn add_seconds(t: &Time, secs: f64) -> Time;
    fn x_checked(s: &CStaking, chain: u8, user: &Address, w0: u64, w1: u64, w2: u64, w3: u64, w4: u64, w5: u64, w6: u64, w7: u64, w8: u64, w9: u64, w10: u64, old: Option<u64>) -> Result<Profile, Error>;
    fn x_unlist(m: &mut L1Map<Address, [u64; 4]>, user: Address) -> Option<[u64; 4]>;
    fn x_activate(s: &mut CStaking, user: Address) -> Result<(), Error>;
    fn x_jail(s: &mut CStaking, chain: u8, v: &Address, until: Option<Time>);
    fn x_retire(s: &mut CStaking, user: &Address, signer: &Address);
}
impl CStaking {
    /// Stand-in for 0x3c3a700. It reads the profile word by word, so that the compiler sees a read-only argument.
    #[inline(never)]
    fn checked(&self, chain: u8, user: &Address, p: Profile, old: Option<u64>) -> Result<Profile, Error> {
        let w: [u64; 11] = unsafe { std::mem::transmute(p) };
        unsafe { x_checked(self, chain, user, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], old) }
    }
}
mod callees {
    use super::*;
    #[inline(never)] pub(crate) fn unlist(m: &mut L1Map<Address, [u64; 4]>, user: Address) -> Option<[u64; 4]> { unsafe { x_unlist(m, user) } }
    impl CStaking {
        #[inline(never)] pub(crate) fn activate(&mut self, user: Address) -> Result<(), Error> { unsafe { x_activate(self, user) } }
        #[inline(never)] pub(crate) fn jail(&mut self, chain: u8, v: &Address, until: Option<Time>) { unsafe { x_jail(self, chain, v, until) } }
        #[inline(never)] pub(crate) fn retire(&mut self, user: &Address, signer: &Address) { unsafe { x_retire(self, user, signer) } }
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
                if !unjailed { self.jail(chain, &signer, None); }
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
                    signer: signer.unwrap_or(old_signer),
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
                if ip.is_some() && !unjailed { self.jail(chain, &new_signer, None); }
                if new_signer != old_signer { self.retire(user, &old_signer); }
            }
            Action::Unregister => {
                if let Some(row) = self.delegations.get(user) && row.total != 0 { return Err(Error::Stake); }
                let signer = self.signer_of(user)?;
                callees::unlist(&mut self.active, *user);
                self.profiles.remove(user);
                self.changes.remove(user);
                self.retire(user, &signer);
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
