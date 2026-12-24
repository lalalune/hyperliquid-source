//! RE-010 probe (MIT): Exchange::activate_outcome_deployer, node 115 FDEs 0x55da6f0 and 0x55daa20
//! (two instantiations over exchange states whose tail differs by 0xb70 bytes). Layout stand-ins:
//! field offsets, the error tags and the callee signatures follow #115; callee bodies are stand-ins
//! and names are invented. The allocator forwards like tikv-jemallocator (sized free); the jemalloc
//! symbols stay unresolved and nothing is executed.
use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);
pub const ZERO: Address = Address([0; 20]);
impl PartialEq for Address {
    fn eq(&self, other: &Self) -> bool {
        self.0[..] == other.0[..]
    }
}
impl Eq for Address {}
impl Address {
    pub fn zero() -> Address {
        Address([0; 20])
    }
}

#[repr(u16)]
pub enum Error {
    Zero = 0,
    Boxed(Box<dyn Fn()>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    Frozen = 0x108,
    Rejected = 0x180,
    OutcomeErr(&'static str) = 0x191,
    DisabledFeature(u8) = 0x193,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

#[derive(Clone, Copy)]
pub struct Time { pub date: i32, pub secs: u32, pub frac: u32 }

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode { A, B, C, D, E }

pub struct User {
    pub words: [u64; 7],
    pub half: u32,
    pub mode: Mode,
}

pub struct Users(pub [u64; 0x728]);
pub struct Names(pub [u64; 0x35]);
pub struct OtherNames(pub [u64; 9]);

#[repr(C)]
pub struct Tracker {
    pub pad: [u64; 0x2b],
    pub venues_len: u64,
    pub pad2: [u64; 7],
    pub venue_limit: u64,
    pub pad3: [u64; 6],
}

#[repr(C)]
pub struct Exchange<const P: usize> {
    pub head: [u64; 12],
    pub now: Time,
    pub pad0: [u32; 9],
    pub other_names: OtherNames,
    pub tracker: Tracker,
    pub paused: bool,
    pub pad1: u8,
    pub deploy_enabled: Option<bool>,
    pub pad2: [u8; 0x50d],
    pub flag_7b8: bool,
    pub flag_7b9: bool,
    pub pad3: [u64; P],
    pub names: Names,
    pub users: Users,
    pub pad4: u32,
    pub frozen: bool,
}

#[derive(Clone, Copy)]
pub enum Category { C0, C1, C2, C3 }

unsafe extern "Rust" {
    fn stake_short(ex: *mut u8, user: &Address, category: u8) -> bool;
    static DEFAULT_USER: LazyLock<User>;
    fn name_taken(name: &[u8], names: &Names, other: &OtherNames) -> bool;
}

impl Users {
    #[inline(never)]
    pub fn get(&self, key: Address) -> Option<&User> {
        assert!(black_box(&key).0[1] != 4);
        assert!(black_box(&key).0[1] != 4);
        if black_box(&key).0[0] == 3 { None } else { Some(unsafe { &*(black_box(self.0.as_ptr()) as *const User) }) }
    }
}

#[inline(never)]
pub fn venue_exists(user: &Address, tracker: &Tracker) -> bool {
    black_box(tracker).pad[black_box(user).0[1] as usize] == 1
}

#[inline(never)]
pub fn add_venue(user: &Address, now: &Time, name: String, tracker: &mut Tracker) {
    black_box((user, now, name, tracker));
}

impl<const P: usize> Exchange<P> {
    #[inline(never)]
    pub fn check_deployment_stake(&self, mut user: Address, category: Category) -> Result<(), Error> {
        user.0[0] ^= black_box(1);
        if unsafe { stake_short(self as *const Self as *mut u8, &user, category as u8) } { Err(Error::Frozen) } else { Ok(()) }
    }

}

fn validate_venue<const P: usize>(ex: &Exchange<P>, user: &Address, name: &str) -> Result<(), &'static str> {
    if ex.deploy_enabled != Some(true) {
        return Err("deployment disabled");
    }
    if *user == Address::zero() {
        return Err("invalid outcome deployer");
    }
    if venue_exists(user, &ex.tracker) {
        return Err("already activated");
    }
    if ex.tracker.venues_len >= ex.tracker.venue_limit {
        return Err("invalid deployer");
    }
    if unsafe { name_taken(name.as_bytes(), &ex.names, &ex.other_names) } {
        return Err("duplicate venue name");
    }
    Ok(())
}

impl<const P: usize> Exchange<P> {
    fn check_user(&self, user: &Address) -> Result<(), Error> {
        if *user != Address::zero() {
            let mode = self.users.get(*user).unwrap_or(unsafe { &*DEFAULT_USER }).mode;
            let allowed = match mode { Mode::E => self.flag_7b8, Mode::A | Mode::B => true, _ => self.flag_7b9 };
            if !allowed {
                return Err(Error::Rejected);
            }
        }
        Ok(())
    }
}
#[inline(never)]
pub fn activate_outcome_deployer<const P: usize>(ex: &mut Exchange<P>, user: &Address, name: String) -> Result<(), Error> {
    if ex.frozen {
        return Err(Error::Frozen);
    }
    ex.check_user(user)?;
    if ex.paused {
        return Err(Error::DisabledFeature(7));
    }
    validate_venue(ex, user, &name).map_err(Error::OutcomeErr)?;
    let now = ex.now;
    ex.check_deployment_stake(*user, Category::C3)?;
    add_venue(user, &now, name, &mut ex.tracker);
    Ok(())
}

#[unsafe(no_mangle)]
pub fn zz(a: &mut Exchange<0x16e>, b: &mut Exchange<0>, u: &Address, n: String, m: String) -> u16 {
    let x = activate_outcome_deployer(a, u, n).is_ok() as u16;
    let y = a.check_deployment_stake(*u, Category::C1).is_ok() as u16 + b.check_deployment_stake(*u, Category::C2).is_ok() as u16;
    let f0: fn(&mut Exchange<0x16e>, &Address, String) -> Result<(), Error> = activate_outcome_deployer;
    let f1: fn(&mut Exchange<0>, &Address, String) -> Result<(), Error> = activate_outcome_deployer;
    black_box((f0, f1));
    black_box((Users::get as fn(&Users, Address) -> Option<&User>, venue_exists as fn(&Address, &Tracker) -> bool, add_venue as fn(&Address, &Time, String, &mut Tracker)));
    black_box((Exchange::<0x16e>::check_deployment_stake as fn(&Exchange<0x16e>, Address, Category) -> Result<(), Error>, Exchange::<0>::check_deployment_stake as fn(&Exchange<0>, Address, Category) -> Result<(), Error>));
    x + y + activate_outcome_deployer(b, u, m).is_ok() as u16
}

use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

