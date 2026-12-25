//! RE-010 #3924. Based on RE-010-node115-validator-l1-vote-entry/l1vote.rs (MIT).
//! Layouts, limits and comparison forms are read from 0x285c300, 0x50a4f80 and
//! 0x50a53b0; names are chosen here. Variant names follow the action decoder.
#![allow(dead_code, improper_ctypes)]
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type User = [u8; 20];

/// 112 bytes; `Result<(), Error>` uses 0x1a2 for `Ok`.
#[repr(u16)]
pub enum Error<'a> {
    Other([u128; 6]) = 0,
    Rejected = 0x2c,
    Token = 0xfb,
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
#[cfg_attr(test, derive(Debug, PartialEq))]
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

#[cfg_attr(test, derive(Debug, PartialEq))]
pub enum Action {
    D(String),
    Q(User, bool),
    C(String, User),
    P(String, bool),
    G(String, bool),
    O(Outcome),
    E {
        token: u32,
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

#[cfg(not(test))]
pub struct State([u64; 4]);

#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::{check_token, process, State};

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn process(ctx: &mut State, user: &User, vote: Action) -> Result<u8, Error<'static>>;
    safe fn check_token(name: &String) -> Result<(), Error<'_>>;
}

/// ThinLTO inlines the string copy into the handler.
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
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            Self::Data(s, w) => Self::Data(s.clone(), *w),
            Self::V1 => Self::V1,
            Self::V2 => Self::V2,
            Self::V3 => Self::V3,
            Self::V4 => Self::V4,
            Self::V5 => Self::V5,
            Self::V6 => Self::V6,
            Self::V7 => Self::V7,
            Self::V8 => Self::V8,
            Self::V9 => Self::V9,
            Self::V10 => Self::V10,
            Self::V11 => Self::V11,
            Self::V12 => Self::V12,
            Self::V13 => Self::V13,
        }
    }
}

/// Call boundary for the separate, copy-specific vote processor.
#[inline(never)]
pub fn apply(ctx: &mut State, user: &User, vote: Action) -> Result<u8, Error<'static>> {
    process(ctx, user, vote)
}

// Keeping this free function in its own codegen unit lets the validation
// error and the subsequent vote result share a stack slot under ThinLTO.
mod validation {
    use super::{check_token, Action, Error};
    /// D and G compile to `ult 101` / `ult 21` (cmp 0x65/0x15, jae) and P to
    /// `ugt 100` / `ugt 20` (cmp 0x64/0x14, jbe), so the two arms use the two forms.
    pub fn validate(action: &Action) -> Result<(), Error<'_>> {
        match action {
            Action::D(s) | Action::G(s, _) => {
                if s.len() <= 100 {
                    if s.len() > 20 {
                        return Err(Error::NameLength);
                    }
                } else {
                    return Err(Error::TooLong(s));
                }
            }
            Action::C(t, _) => check_token(t)?,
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
    validation::validate(action)?;
    let r = apply(ctx, user, action.clone())?;
    Ok(Resp::Voted(r))
}

fn main() {
    b(validator_l1_vote as *const ());
}
