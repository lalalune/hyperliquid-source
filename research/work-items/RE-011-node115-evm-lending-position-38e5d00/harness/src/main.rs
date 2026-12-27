//! Clean-room source for node #115 HyperEVM read precompile 0x0811
//! (user borrow-lend position callback `0x38e5d00..0x38e64ac`).
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs, unused)]
use alloy_primitives::{Address, Bytes};
use alloy_sol_types::{sol_data, SolType, SolValue};
use balances::{L1Map, Lending, UserAddress, UserTokenState};
use errors::{BoleError, Halt, NodeError};
use node_state::Spot;
use std::any::Any;
use std::collections::VecDeque;
use std::hint::black_box as keep;
use std::panic::{catch_unwind, AssertUnwindSafe};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Build-device fillers: they only move the codegen-unit partition so the ring
/// searches and map helpers stay out-of-line as in node #115.
macro_rules! seq {
    (1 $s:ident) => {
        keep($s.0);
        keep($s.0);
        keep($s.0);
        keep($s.0);
    };
    (2 $s:ident) => {
        seq!(1 $s);
        seq!(1 $s);
        seq!(1 $s);
        seq!(1 $s);
    };
    (3 $s:ident) => {
        seq!(2 $s);
        seq!(2 $s);
        seq!(2 $s);
        seq!(2 $s);
    };
    (4 $s:ident) => {
        seq!(3 $s);
        seq!(3 $s);
        seq!(3 $s);
        seq!(3 $s);
    };
    (5 $s:ident) => {
        seq!(4 $s);
        seq!(4 $s);
        seq!(4 $s);
        seq!(4 $s);
    };
}

const MAX_INPUT_LEN: usize = 2000;
const BASE_GAS: u64 = 1000;
const GAS_PER_BYTE: u64 = 33;

/// Only offsets `0x10` (`spot`) and `0x48` (`lending`) are read by `0x38e5d00`.
#[repr(C)]
pub struct ReadContext<'a> {
    pub unread_00: [u64; 2],
    pub spot: &'a Spot,
    pub unread_18: [u64; 6],
    pub lending: &'a Lending,
}

#[repr(C)]
pub struct ReadOutput {
    pub bytes: Bytes,
    pub gas_used: u64,
}
pub type ReadResult = Result<ReadOutput, Halt>;

/// Stand-in: only the signature of `0x452a890` is modelled.
#[inline(never)]
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        text.to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "Box<dyn Any>".to_string()
    }
}

/// `0x3897020`: ABI `(address, uint64)` validator/decoder.
#[inline(never)]
fn decode_user_u64(input: &[u8]) -> alloy_sol_types::Result<(Address, u64)> {
    <(sol_data::Address, sol_data::Uint<64>)>::abi_decode_validate(input)
}

trait Arguments: Sized {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self>;
}

struct PositionArgs {
    user: UserAddress,
    token: u64,
}

impl Arguments for PositionArgs {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self> {
        match decode_user_u64(input) {
            Ok((ref user, token)) => Ok(Self {
                user: UserAddress(user.0 .0),
                token,
            }),
            Err(error) => Err(error),
        }
    }
}

#[inline]
fn decode<A: Arguments>(input: &[u8]) -> Option<A> {
    match catch_unwind(AssertUnwindSafe(|| A::decode(input))) {
        Ok(result) => result.ok(),
        Err(payload) => {
            node_state::argument_summary();
            panic_message(payload);
            None
        }
    }
}

#[inline(always)]
fn finish<A: Arguments, T: SolValue>(
    input: &[u8],
    gas_limit: u64,
    gas: u64,
    read: impl FnOnce(A) -> Result<T, Halt>,
) -> ReadResult {
    let arguments = match decode::<A>(input) {
        Some(arguments) => arguments,
        None => return Err(Halt::Other("Invalid input".to_string().into())),
    };
    let values = read(arguments)?;
    let bytes = Bytes::from(values.abi_encode());
    let cost = GAS_PER_BYTE.saturating_mul(bytes.len() as u64);
    let gas_used = match gas.overflowing_add(cost) {
        (sum, false) => sum,
        _ => gas.saturating_add(cost),
    };
    if gas_used > gas_limit {
        return Err(Halt::OutOfGas);
    }
    Ok(ReadOutput { bytes, gas_used })
}

#[derive(Default, Clone, Copy)]
struct Amount(u64, u64);

struct Keys<'a> {
    state: &'a Lending,
    token_a: &'a u64,
    token_b: &'a u64,
}

/// Stand-in for `0x46df170` (pair-value scaling helper); only its ABI is modelled.
#[inline(never)]
fn amounts(state: &UserTokenState, keys: &Keys<'_>) -> (Option<Amount>, Option<Amount>) {
    keep((
        state.supplied,
        state.borrowed,
        keys.state as *const _ as usize,
        *keys.token_a,
        *keys.token_b,
    ));
    if keep(false) {
        (Some(Amount(1, 2)), Some(Amount(3, 4)))
    } else {
        (None, None)
    }
}

fn check_token(spot: &Spot, token: u64) -> Result<u64, NodeError> {
    if token >= spot.tokens.len() as u64 {
        return Err(NodeError::UnknownToken(token));
    }
    Ok(token)
}

fn check_reserve(state: &Lending, token: u64) -> Result<(), NodeError> {
    if !state.prefix.reserves.contains_key(&token) {
        return Err(NodeError::Bole(BoleError::Missing));
    }
    Ok(())
}

fn read_position(
    spot: &Spot,
    state: &Lending,
    user: &UserAddress,
    raw_token: u64,
) -> Result<(u64, u64, u64, u64), Halt> {
    let entry;
    let user_copy;
    let token = check_token(spot, raw_token)?;
    check_reserve(state, token)?;
    let reserve_token = token;
    user_copy = *user;
    let user_state = state.user(user_copy);
    entry = match user_state.positions.get(&reserve_token) {
        Some(value) => UserTokenState {
            supplied: value.supplied,
            borrowed: value.borrowed,
        },
        None => return Err(NodeError::from(BoleError::Missing).into()),
    };
    let keys = Keys {
        state,
        token_a: &reserve_token,
        token_b: &token,
    };
    let halves = amounts(&entry, &keys);
    let borrowed = halves.1.map_or((0, 0), |pair| (pair.0, pair.1));
    let supplied = halves.0.map_or((0, 0), |pair| (pair.0, pair.1));
    Ok((supplied.0, supplied.1, borrowed.0, borrowed.1))
}

/// `0x0811`: user borrow-lend position callback (`0x38e5d00..0x38e64ac`).
#[inline(never)]
fn lending_position(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    let (spot, state) = (ctx.spot, ctx.lending);
    let long = input.len() > MAX_INPUT_LEN;
    let gas = BASE_GAS.wrapping_add(GAS_PER_BYTE.wrapping_mul(input.len() as u64));
    if long {
        return Err(Halt::OutOfGas);
    }
    if gas > gas_limit {
        return Err(Halt::OutOfGas);
    }
    finish(input, gas_limit, gas, |args: PositionArgs| {
        read_position(spot, state, &args.user, args.token)
    })
}

/// Build device: weights on the units of `VecDeque` and `L1Map` so the ring
/// binary searches stay out-of-line in their own codegen units.
pub struct Mark(pub u64);
trait Heavy {
    fn heavy(&mut self);
}
impl Heavy for L1Map<u64, Mark> {
    #[inline(never)]
    fn heavy(&mut self) {
        let s = self.get(&1).unwrap();
        seq!(5 s);
    }
}
impl Heavy for VecDeque<Mark> {
    #[inline(never)]
    fn heavy(&mut self) {
        let s = &mut self[0];
        seq!(5 s);
    }
}

fn main() {
    keep(&mut L1Map::Tree(std::collections::BTreeMap::from([(
        1,
        Mark(1),
    )])))
    .heavy();
    keep(&mut VecDeque::from([Mark(1)])).heavy();
    keep(lending_position as fn(&ReadContext<'_>, &[u8], u64) -> ReadResult);
    keep(errors::traced as fn(&NodeError) -> String);
}
