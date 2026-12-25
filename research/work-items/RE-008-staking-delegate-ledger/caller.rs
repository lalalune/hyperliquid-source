// SPDX-License-Identifier: MIT
//! RE-008 #3928. Adapted from RE-008-staking-token-delegate/delegate.rs.
//! Model just the touched fields. Unrecovered helpers have external Rust contracts.
#![allow(improper_ctypes)]
use p::{
    Address,
    staking::{Chain, Op as Mode, Request, Rule, Staking as State, UserError as Error},
    time::Moment as Time,
    wei::Wei,
};
use std::collections::BTreeMap;
type Exemptions = BTreeMap<Address, ()>;
fn require_native(tag: u32, missing: Error) -> Result<(), Error> {
    if tag == 1 { Ok(()) } else { Err(missing) }
}

#[repr(C)]
pub struct Exchange {
    prefix: [u8; 0x60],
    now: Time,
    pad: [u8; 0x14],
    native: u32,
    pad2: [u8; 0xb16],
    chain: Chain,
    pad3: [u8; 0x1ed],
    staking: State,
}
unsafe extern "Rust" {
    fn registration(state: &State, validator: Address) -> Result<Time, Error>;
    fn exempt(chain: Chain) -> &'static Exemptions;
    fn deadline(registered: Time, seconds: f64) -> Time;
}

#[inline(never)]
pub fn lookup<'a>(set: &'a Exemptions, validator: &Address) -> Option<&'a ()> {
    set.get(validator)
}

#[unsafe(no_mangle)]
pub fn token_delegate(
    e: &mut Exchange,
    user: &Address,
    validator: &Address,
    amount: u64,
    kind: u8,
) -> Result<(), Error> {
    require_native(e.native, Error::Missing)?;
    if amount == 0 {
        return Err(Error::Zero);
    }
    let mode = match kind {
        0 => Mode::Delegate(false),
        1 => {
            let minimum = if user == validator {
                let registered = unsafe { registration(&e.staking, *validator) }?;
                if lookup(unsafe { exempt(e.chain) }, validator).is_some() {
                    e.staking.min_self.0
                } else if {
                    let expiry = unsafe { deadline(registered, 31_557_600.0) };
                    let now = e.now;
                    expiry < now
                } {
                    0
                } else {
                    e.staking.min_self.0
                }
            } else {
                0
            };
            Mode::Undelegate(Rule::Checked {
                min_left: Wei(minimum),
            })
        }
        other => Mode::Undelegate(Rule::Unchecked(other as u64)),
    };
    e.staking.change_delegation(&Request {
        chain: e.chain,
        now: e.now,
        user: *user,
        validator: *validator,
        wei: Wei(amount),
        op: mode,
    })?;
    Ok(())
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(offset_of!(Exchange, staking) == 0xd88);
    assert!(size_of::<State>() == 784 && align_of::<State>() == 8);
    assert!(offset_of!(State, min_self) == 776);
    assert!(size_of::<Request>() == 80 && align_of::<Request>() == 8);
    assert!(offset_of!(Request, op) == 0 && offset_of!(Request, wei) == 16);
    assert!(offset_of!(Request, now) == 24 && offset_of!(Request, user) == 36);
    assert!(offset_of!(Request, validator) == 56 && offset_of!(Request, chain) == 76);
    assert!(size_of::<Mode>() == 16 && align_of::<Mode>() == 8);
    assert!(size_of::<Result<(), Error>>() == 112 && align_of::<Result<(), Error>>() == 16);
};
