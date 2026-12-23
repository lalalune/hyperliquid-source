//! MIT. Node #115 arm 21 entry, based on the MIT probe in
//! RE-010-node115-validator-l1-vote-entry. The comparison emits objects only. The three
//! out-of-scope callees are external Rust ABI declarations.
//! Layouts, limits and comparison forms are read from 0x285c300, 0x50a4f80 and
//! 0x50a53b0; names are chosen here. Variant names follow the action decoder.
#![allow(dead_code, improper_ctypes)]
use std::hint::black_box as b;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type User = [u8; 20];

/// Layout probe for the validation errors only. The copy here carries no owned
/// fields. Do not infer Copy for the production error or use the reduced enum
/// as an FFI representation of arbitrary live node errors.
/// 112 bytes; `Result<(), Error>` uses 0x1a2 for `Ok`.
#[derive(Clone, Copy)]
#[repr(u16)]
pub enum Error<'a> {
    Other([u128; 6]) = 0,
    VoteRejected = 0x2c,
    InvalidName = 0xfb,
    NameLength = 0x155,
    TooLong(&'a String) = 0x158,
    Last = 0x1a1,
}

#[repr(u8)]
pub enum Resp {
    Rows(Vec<u64>) = 0,
    Wide([u128; 7]) = 1,
    Voted(u8) = 0xa,
    Done = 0xe,
}
pub type Reply<'a> = Result<Resp, Error<'a>>;

/// Payload of variant 5. Its first word holds 13 niche values.
pub enum Outcome {
    Data(String, [u64; 19]),
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
}

pub enum Action {
    D(String),
    Q(User, bool),
    C(String, User),
    P(String, bool),
    G(String, bool),
    O(Outcome),
    E {
        token: u64,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: User,
        evm_rebalance_contract: User,
    },
}

const _: () = {
    assert!(size_of::<Action>() == 0xb0 && size_of::<Error>() == 112);
    assert!(size_of::<Reply>() == 128);
};

pub struct State([u64; 4]);

#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::{check_token, clone_outcome, submit_vote};

#[cfg(not(test))]
unsafe extern "Rust" {
    fn clone_outcome(source: &Outcome) -> Outcome;
    fn submit_vote(ctx: &mut State, user: &User, vote: Action) -> Result<u8, Error<'static>>;
    fn check_token(name: &String) -> Result<(), Error<'_>>;
}

/// In its own codegen unit, so the copy is inlined by ThinLTO rather than before it.
mod text {
    /// The slice keeps the capacity equal to the length without a layout check.
    pub fn copy(s: &String) -> String {
        s[..s.len()].to_owned()
    }
}

impl Clone for Action {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Action::D(s) => Action::D(text::copy(s)),
            Action::Q(u, f) => Action::Q(*u, *f),
            Action::C(t, u) => Action::C(text::copy(t), *u),
            Action::P(s, f) => Action::P(text::copy(s), *f),
            Action::G(s, f) => Action::G(text::copy(s), *f),
            Action::O(o) => Action::O(o.clone()),
            Action::E {
                token,
                technical_staker,
                treasury_staker,
                treasury_evm_address,
                evm_rebalance_contract,
            } => Action::E {
                token: *token,
                technical_staker: *technical_staker,
                treasury_staker: *treasury_staker,
                treasury_evm_address: *treasury_evm_address,
                evm_rebalance_contract: *evm_rebalance_contract,
            },
        }
    }
}

impl Clone for Outcome {
    /// Preserve the local, direct call boundary to the converter.
    #[inline(never)]
    fn clone(&self) -> Self {
        unsafe { clone_outcome(self) }
    }
}

/// Preserve the local, direct call boundary to the state transition.
#[inline(never)]
pub fn apply(ctx: &mut State, user: &User, vote: Action) -> Result<u8, Error<'static>> {
    unsafe { submit_vote(ctx, user, vote) }
}

impl Action {
    /// D and G compile to `ult 101` / `ult 21` (cmp 0x65/0x15, jae) and P to
    /// `ugt 100` / `ugt 20` (cmp 0x64/0x14, jbe), so the two arms use the two forms.
    fn validate(&self) -> Result<(), Error<'_>> {
        match self {
            Action::D(s) | Action::G(s, _) => {
                if s.len() <= 100 {
                    if s.len() <= 20 {
                    } else {
                        return Err(Error::NameLength);
                    }
                } else {
                    return Err(Error::TooLong(s));
                }
            }
            Action::C(t, _) => unsafe { check_token(t) }?,
            Action::P(s, _) => {
                if s.len() > 100 {
                    return Err(Error::TooLong(s));
                }
                if s.len() > 20 {
                    return Err(Error::NameLength);
                }
            }
            Action::Q(..) | Action::O(_) | Action::E { .. } => {}
        }
        Ok(())
    }
}

pub fn validator_l1_vote<'a>(action: &'a Action, user: &User, ctx: &mut State) -> Reply<'a> {
    let validation = action.validate();
    if validation.is_err() {
        return errors::report_error(&validation);
    }
    let r = apply(ctx, user, action.clone())?;
    Ok(Resp::Voted(r))
}

fn main() {
    b(validator_l1_vote as *const ());
}

// Borrow the result through a separate module so its storage can be reused
// by apply on success. The caller has already excluded Ok.
mod errors {
    use super::{Error, Reply};
    pub fn report_error<'a>(validation: &Result<(), Error<'a>>) -> Reply<'a> {
        Err(validation.unwrap_err())
    }
}
