//! RE-008 #3928. Second TokenDelegate handler of node #115 (0x55f4020, 893 B).
//! Adapted from RE-008-staking-token-delegate/delegate.rs (0x2c68bb0, 720 B): other Exchange
//! offsets, the native check also returns the token word at +0x88, and after a successful ledger
//! call an event is passed by value to an external recorder (GOT 0x64ebc48).
//! Only the touched fields are modelled. Unrecovered helpers are external Rust contracts.
#![allow(improper_ctypes)]
use std::collections::BTreeMap;
type Address = [u8; 20];
type Exemptions = BTreeMap<Address, ()>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Time {
    day: i32,
    seconds: u32,
    nanos: u32,
}

#[repr(u16)]
pub enum Error {
    Wide([u128; 6]) = 0,
    Zero = 0x33,
    Registration = 0x95,
    Missing = 0x10a,
    Ledger = 0x10b,
    Last = 0x1a1,
}

impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_error(self) }
    }
}

fn require_native(tag: u32, token: u64, missing: Error) -> Result<u64, Error> {
    if tag == 1 { Ok(token) } else { Err(missing) }
}

#[repr(C)]
pub struct Exchange {
    prefix: [u8; 0x60],
    now: Time,
    pad: [u8; 0x14],
    native: u32,
    token: u64,
    f90: [u8; 0x730],
    events: [u8; 0xf4a],
    chain: u8,
    pad3: [u8; 0x1ed],
    staking: [u8; 0x308],
    minimum: u64,
}

// Declaration order is the store order observed in #115; rustc lays the fields out as
// amount, token, exchange, f90, user, validator, chain, undelegate (offsets 0..0x49).
pub struct Event<'a> {
    exchange: &'a Exchange,
    chain: u8,
    user: Address,
    validator: Address,
    amount: u64,
    undelegate: bool,
    token: u64,
    f90: &'a [u8; 0x730],
}

#[allow(dead_code)]
pub struct Request {
    now: Time,
    chain: u8,
    user: Address,
    validator: Address,
    amount: u64,
    mode: Mode,
}

#[repr(u64)]
pub enum Mode {
    Undelegate(u64),
    Unchecked(u64),
    Delegate(bool),
}

unsafe extern "Rust" {
    fn release_error(e: &mut Error);
    fn ledger(state: &mut [u8; 0x308], request: Request) -> Result<(), Error>;
    fn registration(state: &[u8; 0x308], validator: Address) -> Result<Time, Error>;
    fn exempt(chain: u8) -> &'static Exemptions;
    fn deadline(registered: Time, seconds: f64) -> Time;
    fn record(events: *mut [u8; 0xf4a], event: Event);
}

#[inline(never)]
pub fn lookup<'a>(set: &'a Exemptions, validator: &Address) -> Option<&'a ()> {
    set.get(validator)
}

#[unsafe(no_mangle)]
pub fn token_delegate_event(
    e: &mut Exchange,
    user: &Address,
    validator: &Address,
    amount: u64,
    kind: u8,
) -> Result<(), Error> {
    let token = require_native(e.native, e.token, Error::Missing)?;
    if amount == 0 {
        return Err(Error::Zero);
    }
    // Written through a u8 so the flag is materialised once, before the switch (see README).
    let undelegate = (kind != 0) as u8 != 0;
    let mode = match kind {
        0 => Mode::Delegate(false),
        1 => {
            let minimum = if user == validator {
                let registered = unsafe { registration(&e.staking, *validator) }?;
                if lookup(unsafe { exempt(e.chain) }, validator).is_some() {
                    e.minimum
                } else if {
                    let expiry = unsafe { deadline(registered, 31_557_600.0) };
                    let now = e.now;
                    expiry < now
                } {
                    0
                } else {
                    e.minimum
                }
            } else {
                0
            };
            Mode::Undelegate(minimum)
        }
        other => Mode::Unchecked(other as u64),
    };
    unsafe {
        ledger(
            &mut e.staking,
            Request {
                chain: e.chain,
                now: e.now,
                user: *user,
                validator: *validator,
                amount,
                mode,
            },
        )
    }?;
    let event = Event {
        exchange: e,
        chain: e.chain,
        user: *user,
        validator: *validator,
        amount,
        undelegate: undelegate,
        token,
        f90: &e.f90,
    };
    unsafe { record(&raw const e.events as *mut _, event) };
    Ok(())
}

