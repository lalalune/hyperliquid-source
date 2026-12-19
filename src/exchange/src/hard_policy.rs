//! VoteGlobalAction::SetHardPolicy (vote word 113, short name `XX`) in the three #115
//! vote_global.rs handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50`, from the arm the
//! jump table selects to the call of the threshold setter. See
//! RE-009-i3923-hard-policy-vote-115.
//!
//! The setter (`0x2bf2a60`, `0x54cf1b0`, `0x54cf3c0`) stores the pair this returns in the
//! tracker that [`HardPolicy::selector`] names and then rechecks it (selector 0: the Bridge2
//! deposit votes; 2 and 3: the two hash-signature trackers). That state is not held by
//! [`crate::orchestrator::Exchange`], so this module stops at the setter's arguments.

use action_dispatch::{accounts::decimal_f64, selection::DispatchError};
use action_wire::user::nested::global::{UpperXx, XxName};

/// Longest accepted `q` or `i`, in bytes (`cmp r14, 0x65` / `cmp r15, 0x65`, `jae`).
pub const MAX_TEXT_LEN: usize = 100;
/// Upper bound of the stored fraction (`0x459a10`).
pub const FRACTION_CAP: f64 = 0.7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardPolicyError {
    /// `0x158`: a text longer than [`MAX_TEXT_LEN`]; the handler writes its length at +0x18.
    TooLong(usize),
    /// The status of the text parser `0x421e4e0` (`0xb0`: not a decimal, `0xaf`: no `f64`).
    Text(u16),
}

impl HardPolicyError {
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLong(_) => 0x158,
            Self::Text(status) => *status,
        }
    }
}

/// The setter's arguments: `S`, the selector byte (`esi`), `xmm0` and `xmm1`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HardPolicy {
    pub tracker: XxName,
    pub fraction: f64,
    pub second: f64,
}

impl HardPolicy {
    /// The selector byte: the decoder's index of the name (`d`, `v`, `l`, `a` = 0..3).
    pub fn selector(&self) -> u8 {
        match self.tracker {
            XxName::D => 0,
            XxName::V => 1,
            XxName::L => 2,
            XxName::A => 3,
        }
    }
}

/// Caller clamp before the setter call, bit for bit: a non-finite fraction becomes 1.0, any
/// other is `minsd(0.7, maxsd(0.0, q))` (so -0.0 stays -0.0); a non-finite second value
/// becomes 1.0. Text from [`decimal_f64`] is always finite, so the 1.0 defaults are not
/// reached from this action.
pub fn clamp(fraction: f64, second: f64) -> (f64, f64) {
    let first = if !fraction.is_finite() {
        1.0
    } else {
        let low = if 0.0 > fraction { 0.0 } else { fraction };
        if FRACTION_CAP < low {
            FRACTION_CAP
        } else {
            low
        }
    };
    (first, if second.is_finite() { second } else { 1.0 })
}

fn number(text: &str) -> Result<f64, HardPolicyError> {
    if text.len() > MAX_TEXT_LEN {
        return Err(HardPolicyError::TooLong(text.len()));
    }
    decimal_f64(text).map_err(|error| match error {
        DispatchError::Rejected(status) => HardPolicyError::Text(status),
        other => unreachable!("decimal_f64 returned {other:?}"),
    })
}

/// The arm: `q` is checked and parsed before `i` is looked at, so a bad `q` wins over a
/// too-long `i`. On success the handler returns `0x1a2` after the setter call.
pub fn hard_policy(action: &UpperXx<'_>) -> Result<HardPolicy, HardPolicyError> {
    let q = number(action.q)?;
    let i = number(action.i)?;
    let (fraction, second) = clamp(q, i);
    Ok(HardPolicy {
        tracker: action.n,
        fraction,
        second,
    })
}
