//! Node #115 validator action entry, rebuilt with rustc 1.95.0 and ThinLTO.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::panic::Location;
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
        if f == 0 { unsafe { _rjem_malloc(layout.size()) } } else { unsafe { _rjem_mallocx(layout.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy)]
pub struct Moment { day: i32, second: u32, nano: u32 }
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    DisabledOnChain = 0x92,
    NotAllowed = 0x98,
    NoNativeToken = 0x10a,
    Balance = 0x10b,
    DelegationsDisabled = 0x10c,
    BelowRequirement = 0x145,
    InputNumber(u64) = 0x154,
    InvalidInput = 0x155,
    Last = 0x1a1,
}
impl Drop for UserError {
    #[inline]
    fn drop(&mut self) { drop_error(self) }
}
#[inline(never)]
fn drop_error(error: &mut UserError) { black_box(error); }
#[derive(Clone)]
#[repr(C)]
pub struct Profile {
    name: String,
    description: String,
    rest: [u8; 32],
}
#[derive(Clone)]
#[repr(C)]
pub struct Register {
    profile: Profile,
    disable_delegations: bool,
    wei: u64,
    tail: u64,
}
#[derive(Clone)]
#[repr(C)]
pub struct Change {
    name: Option<String>,
    description: Option<String>,
    commission: Option<u64>,
    ip: Option<[u8; 4]>,
    other: u8,
    signer: Option<Address>,
}
#[derive(Clone)]
pub enum Action {
    Register(Register),
    Change(Change),
    Unregister,
}
#[repr(C)]
pub struct Staking {
    bytes: [u64; 4],
}
/// The fields this function reads, at the node's offsets. The rest is padding.
#[repr(C)]
pub struct Exchange {
    a: [u64; 12],
    now: Moment,
    b: [u8; 0x14],
    has_native_token: bool,
    c: [u8; 0xb19],
    chain: u8,
    d: [u8; 0x1ed],
    staking: Staking,
    e: [u8; 0x2b8],
    allowed: BTreeSet<Address>,
    f: [u8; 0x18],
    requirement: u64,
    g: [u8; 0x4c],
    open: bool,
}
const _: () = {
    assert!(std::mem::offset_of!(Exchange, now) == 0x60);
    assert!(std::mem::offset_of!(Exchange, has_native_token) == 0x80);
    assert!(std::mem::offset_of!(Exchange, chain) == 0xb9a);
    assert!(std::mem::offset_of!(Exchange, staking) == 0xd88);
    assert!(std::mem::offset_of!(Exchange, allowed) == 0x1060);
    assert!(std::mem::offset_of!(Exchange, requirement) == 0x1090);
    assert!(std::mem::offset_of!(Exchange, open) == 0x10e4);
    assert!(size_of::<Action>() == 0x68);
};

// Functions in another crate, reached through pointer slots. Contracts only.
unsafe extern "Rust" {
    safe fn current_signer(staking: &Staking, user: Address) -> Result<Address, UserError>;
    safe fn permits_signer_change(staking: &Staking, chain: u8, user: Address, at: &'static Location<'static>) -> bool;
    safe fn undelegated_balance(staking: &Staking, user: Address) -> u64;
    safe fn apply_action(staking: &mut Staking, chain: u8, now: &Moment, user: Address, action: Action) -> Result<(), UserError>;
}

const LIMIT: u64 = 0xccccccccccccccc;

fn checked(wei: u64) -> Result<u64, UserError> {
    if wei < LIMIT { Ok(wei) } else { Err(UserError::InputNumber(wei)) }
}

fn same<T: PartialEq>(current: T, new: &T) -> bool {
    current == *new
}

impl Staking {
    fn permits(&self, chain: u8, user: &Address) -> bool {
        permits_signer_change(self, chain, *user, const { Location::caller() })
    }
    fn apply(&mut self, chain: u8, now: Moment, user: &Address, action: Action) -> Result<(), UserError> {
        apply_action(self, chain, &now, *user, action)
    }
}

impl Exchange {
    fn native_token(&self) -> Result<(), UserError> {
        self.has_native_token.then_some(()).ok_or(UserError::NoNativeToken)
    }

    fn can_fund(&self, user: &Address, wei: u64, requirement: u64) -> Result<(), UserError> {
        if wei < requirement {
            return Err(UserError::BelowRequirement);
        }
        if undelegated_balance(&self.staking, *user) < wei {
            return Err(UserError::Balance);
        }
        Ok(())
    }

    /// Contract for `0x2c6bad0`.
    #[inline(never)]
    fn delegate(&mut self, user: &Address, validator: &Address, wei: u64) -> Result<(), UserError> {
        black_box((self as *mut Self, user, validator, wei));
        black_box(Err(UserError::InputNumber(3)))
    }

    /// `0x2c77640..0x2c77ba5`
    #[unsafe(no_mangle)]
    pub fn validator_action(&mut self, user: &Address, action: &Action) -> Result<(), UserError> {
        if let Action::Unregister = action {
            return Err(UserError::DisabledOnChain);
        }
        if !self.open && !self.allowed.contains(user) {
            return Err(UserError::NotAllowed);
        }
        let staking = &self.staking;
        let chain = self.chain;
        match action {
            Action::Register(register) => {
                if chain == 0 {
                    return Err(UserError::DisabledOnChain);
                }
                let wei = checked(register.wei)?;
                let requirement = self.requirement;
                if requirement != 0 || wei != 0 {
                    if register.disable_delegations {
                        return Err(UserError::DelegationsDisabled);
                    }
                    self.native_token()?;
                    self.can_fund(user, wei, requirement)?;
                }
            }
            Action::Change(change) => {
                let &Change { ip, signer, .. } = change;
                if let Some(signer) = signer {
                    if !same(current_signer(staking, *user)?, &signer) && !staking.permits(chain, user) {
                        return Err(UserError::InvalidInput);
                    }
                }
                if chain == 0 && ip.is_some() {
                    return Err(UserError::DisabledOnChain);
                }
            }
            Action::Unregister => {}
        }
        match self.staking.apply(chain, self.now, user, action.clone()) {
            Ok(()) => {}
            error => return error,
        }
        if let Action::Register(register) = action {
            let wei = checked(register.wei)?;
            if wei != 0 {
                // The registration stands even if this delegation fails.
                if let Err(error) = self.delegate(user, user, wei) {
                    drop(error);
                }
            }
        }
        Ok(())
    }
}

/// Second callers, so the two local callees stay separate functions.
#[unsafe(no_mangle)]
pub fn keep(exchange: &mut Exchange, a: &Address, b: &Address, action: &Action, wei: u64) -> (bool, Action) {
    (exchange.delegate(a, b, wei).is_ok(), action.clone())
}
