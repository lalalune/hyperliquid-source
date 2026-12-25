#![forbid(unsafe_code)]
#![allow(dead_code)]
mod other;

use bytes::Bytes;
use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use std::hash::{Hash, Hasher};
use std::hint::black_box as b;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);

impl<const N: usize> Hash for FixedBytes<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

pub type User = FixedBytes<20>;

#[repr(u16)]
pub enum ActionError {
    Other([u128; 6]),
    CrossMaster = 0x199,
    Last = 0x1a1,
}

#[repr(C)]
pub struct EvmExtra {
    pub data: Bytes,
    pub rest: [u64; 7],
}

#[repr(C)]
pub struct Validated {
    pub p0: [u64; 6],
    pub opt_bytes: Option<Bytes>,
    pub p1: [u64; 7],
    pub dest: User,
    pub from_sub: Option<User>,
    pub p2: [u8; 7],
}

#[repr(C)]
pub struct SendArgs<A> {
    pub f0: A,
    pub f1: A,
    pub f2: A,
    pub f3: A,
    pub f4: A,
    pub f5: A,
}

#[repr(C)]
pub struct Action {
    pub f0: String,
    pub f1: String,
    pub f2: String,
    pub f3: String,
    pub f4: String,
    pub f5: String,
    pub nonce: u64,
}

#[cfg(all(not(feature = "recording"), not(feature = "wrong_offset")))]
const SUB_TO_MASTER_OFFSET: usize = 0x3ca0;
#[cfg(all(feature = "recording", not(feature = "wrong_offset")))]
const SUB_TO_MASTER_OFFSET: usize = 0x4810;
#[cfg(feature = "wrong_offset")]
const SUB_TO_MASTER_OFFSET: usize = 0x3c98;

#[repr(C)]
pub struct State {
    pub pad: [u8; SUB_TO_MASTER_OFFSET],
    pub sub_to_master: IndexMap<User, User, RandomState>,
}

#[inline(never)]
pub fn validate(
    _s: &State,
    _args: &SendArgs<&String>,
    _opt: Option<EvmExtra>,
) -> Result<Validated, ActionError> {
    b((_s as *const _, _args as *const _, &_opt as *const _));
    Err(ActionError::CrossMaster)
}

#[inline(never)]
pub fn execute(
    _s: &mut State,
    _caller: &User,
    _v: Validated,
    _nonce: Option<u64>,
) -> Result<(), ActionError> {
    b((_s as *const _, _caller as *const _, &_v as *const _, _nonce));
    Ok(())
}

#[inline]
fn user_to_master(state: &State, user: User) -> User {
    other::lookup_master(state, user).unwrap_or(user)
}

#[inline(never)]
pub fn agent_send_asset(
    state: &mut State,
    caller: &User,
    action: &Action,
) -> Result<(), ActionError> {
    let args = SendArgs {
        f0: &action.f0,
        f1: &action.f1,
        f2: &action.f2,
        f3: &action.f3,
        f4: &action.f4,
        f5: &action.f5,
    };
    let validated = validate(state, &args, None)?;
    let from_master = user_to_master(state, validated.from_sub.unwrap_or_else(|| *caller));
    let dest_master = user_to_master(state, validated.dest);
    #[cfg(not(feature = "inverted_eq"))]
    let reject = from_master != dest_master;
    #[cfg(feature = "inverted_eq")]
    let reject = from_master == dest_master;
    if reject {
        return Err(ActionError::CrossMaster);
    }
    execute(state, caller, validated, Some(action.nonce))
}

#[inline(never)]
pub fn keep_c_local(
    m: &mut IndexMap<User, User, RandomState>,
    k: User,
    v: User,
) -> Option<User> {
    m.insert(k, v)
}

#[inline(never)]
pub fn keep_k16(
    m: &mut IndexMap<FixedBytes<16>, [u64; 8], RandomState>,
    k: FixedBytes<16>,
) -> Option<[u64; 8]> {
    m.insert(k, [0; 8])
}

fn main() {
    b(agent_send_asset as *const ());
    b(validate as *const ());
    b(execute as *const ());
    b(other::keep_a as *const ());
    b(other::keep_b as *const ());
    b(keep_c_local as *const ());
    b(keep_k16 as *const ());
}
