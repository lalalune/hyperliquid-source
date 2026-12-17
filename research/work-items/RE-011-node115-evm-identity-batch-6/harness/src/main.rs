//! Clean-room source for the node #115 spot balance read precompile.
#![forbid(unsafe_code)]
use alloy_primitives::{Address, Bytes};
use alloy_sol_types::{sol_data, SolType, SolValue};
use assets::{is_outcome, resolve, Market};
use balances::{Account, Balance, Entry, Store, UserAddress};
use clearinghouses::Clearinghouses;
use errors::{Halt, NodeError};
use node_state::Spot;
use std::any::Any;
use std::collections::VecDeque;
use std::hint::black_box as keep;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::LazyLock;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

const MAX_INPUT_LEN: usize = 2000;
const BASE_GAS: u64 = 1000;
const GAS_PER_BYTE: u64 = 33;

#[repr(C)]
pub struct ReadContext<'a> {
    pub unread_00: u64,
    pub dexes: &'a Clearinghouses,
    pub spot: &'a Spot,
}

#[repr(C)]
pub struct ReadOutput {
    pub bytes: Bytes,
    pub gas_used: u64,
}
pub type ReadResult = Result<ReadOutput, Halt>;

fn input_gas(len: usize) -> Option<u64> {
    if len > MAX_INPUT_LEN {
        None
    } else {
        Some(BASE_GAS + GAS_PER_BYTE * len as u64)
    }
}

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

/// `0x3897020`, shared by the callbacks that take an address and a `uint64`.
#[inline(never)]
fn decode_user_u64(input: &[u8]) -> alloy_sol_types::Result<(Address, u64)> {
    <(sol_data::Address, sol_data::Uint<64>)>::abi_decode_validate(input)
}

trait Arguments: Sized {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self>;
}
struct SpotBalance {
    user: UserAddress,
    asset: u64,
}
impl Arguments for SpotBalance {
    /// The target copies the asset before the address, so the address is bound by reference.
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self> {
        match decode_user_u64(input) {
            Ok((ref user, asset)) => Ok(Self { user: UserAddress(user.0 .0), asset }),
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
fn run_read<A: Arguments>(
    input: &[u8],
    gas_limit: u64,
    read: impl FnOnce(A) -> Result<Vec<u8>, Halt>,
) -> ReadResult {
    let gas = match input_gas(input.len()) {
        Some(gas) if gas <= gas_limit => gas,
        _ => return Err(Halt::OutOfGas),
    };
    let Some(arguments) = decode::<A>(input) else {
        return Err(Halt::Other("Invalid input".to_string().into()));
    };
    let encoded = read(arguments)?;
    let bytes = Bytes::from(encoded.into_boxed_slice());
    let gas_used = gas + GAS_PER_BYTE * bytes.len() as u64;
    if gas_used > gas_limit {
        return Err(Halt::OutOfGas);
    }
    Ok(ReadOutput { bytes, gas_used })
}

static EMPTY_ACCOUNT: LazyLock<Account> =
    LazyLock::new(|| Account::new(std::env::args().count() as u64));

fn outcome_index(asset: u32, dexes: &Clearinghouses, spot: &Spot) -> Result<usize, Halt> {
    match resolve(asset, dexes, &spot.assets)? {
        Market::Spot(index) => Ok(index),
        Market::Perp(_) => Err(NodeError::NotSpotAsset.into()),
    }
}
fn check_token(token: u64, spot: &Spot) -> Result<(), NodeError> {
    if token < spot.tokens.len() as u64 {
        Ok(())
    } else {
        Err(NodeError::UnknownToken(token))
    }
}
/// An outcome asset selects the first token of its pair; any other input is a token index.
fn balance_token(asset: u64, dexes: &Clearinghouses, spot: &Spot) -> Result<u64, Halt> {
    if let Ok(outcome) = u32::try_from(asset) {
        if is_outcome(outcome) {
            let index = outcome_index(outcome, dexes, spot)?;
            return Ok(spot.assets.pairs[index][0]);
        }
    }
    check_token(asset, spot)?;
    Ok(asset)
}

#[inline]
fn search(ring: &VecDeque<Entry>, key: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|entry| entry.key.cmp(key))
}
#[inline]
fn balance_of<'a>(store: &'a Store, key: &u64) -> Option<&'a Balance> {
    match store {
        Store::Tree(tree) => tree.get(key),
        Store::Ring(ring) => search(ring, key)
            .ok()
            .and_then(|i| ring.get(i))
            .map(|entry| &entry.value),
    }
}
#[inline]
fn held(account: &Account, token: u64) -> (u64, u64, u64) {
    balance_of(&account.balances, &token)
        .map_or((0, 0, 0), |b| (b.total, b.hold, b.entry_notional))
}

fn read_balance(
    dexes: &Clearinghouses,
    spot: &Spot,
    user: UserAddress,
    asset: u64,
) -> Result<(u64, u64, u64), Halt> {
    let token = balance_token(asset, dexes, spot)?;
    let account = spot.accounts.get(&user).unwrap_or(&EMPTY_ACCOUNT);
    Ok(held(account, token))
}
/// `0x0801`.
#[inline(never)]
fn spot_balance(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |SpotBalance { user, asset }| {
        Ok(read_balance(ctx.dexes, ctx.spot, user, asset)?.abi_encode())
    })
}

/// Ballast only: enough `VecDeque` code that the ring search gets its own codegen unit.
macro_rules! ring_ballast {
    ($($n:literal)*) => {$(
        keep(VecDeque::<[u32; $n]>::make_contiguous
            as for<'a> fn(&'a mut VecDeque<[u32; $n]>) -> &'a mut [[u32; $n]]);
    )*};
}

fn main() {
    keep(spot_balance as fn(&ReadContext<'_>, &[u8], u64) -> ReadResult);
    keep(errors::traced as fn(&NodeError) -> String);
    ring_ballast!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
}
