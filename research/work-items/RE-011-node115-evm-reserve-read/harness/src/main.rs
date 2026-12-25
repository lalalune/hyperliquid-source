//! Clean-room source for the node #115 read precompile 0x0812 (callback 0x38e64b0),
//! on top of the batch-3 asset read harness.
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs, unused)]
use alloy_primitives::Bytes;
use alloy_sol_types::{sol_data, SolType, SolValue};
use assets::{check_perp, perp_asset, resolve, Market};
use clearinghouses::Clearinghouses;
use errors::{Halt, NodeError};
use node_state::{Bbo, Prices, Spot};
use perp_dex::{Book, PerpDexes, Side};
use std::any::Any;
use std::hint::black_box as keep;
use std::panic::{catch_unwind, AssertUnwindSafe};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Fillers: they only move the codegen-unit partition.
macro_rules! seq {
    (1 $s:ident) => { keep($s.0); keep($s.0); keep($s.0); keep($s.0); };
    (2 $s:ident) => { seq!(1 $s); seq!(1 $s); seq!(1 $s); seq!(1 $s); };
    (3 $s:ident) => { seq!(2 $s); seq!(2 $s); seq!(2 $s); seq!(2 $s); };
    (4 $s:ident) => { seq!(3 $s); seq!(3 $s); seq!(3 $s); seq!(3 $s); };
    (5 $s:ident) => { seq!(4 $s); seq!(4 $s); seq!(4 $s); seq!(4 $s); };
}

const MAX_INPUT_LEN: usize = 2000;
const BASE_GAS: u64 = 1000;
const GAS_PER_BYTE: u64 = 33;

#[repr(C)]
pub struct ReadContext<'a> {
    pub books: &'a PerpDexes,
    pub dexes: &'a Clearinghouses,
    pub spot: &'a Spot,
    pub unread_18: [u64; 2],
    pub prices: &'a Prices,
    pub unread_30: [u64; 3],
    pub bole: &'a store::BoleState,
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

/// `0x3896ec0`, shared by every callback that takes one asset.
#[inline(never)]
fn decode_asset(input: &[u8]) -> alloy_sol_types::Result<(u32,)> {
    <(sol_data::Uint<32>,)>::abi_decode_validate(input)
}

trait Arguments: Sized {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self>;
}
macro_rules! asset_arguments {
    ($($name:ident),*) => {$(
        struct $name { asset: u32 }
        impl Arguments for $name {
            fn decode(input: &[u8]) -> alloy_sol_types::Result<Self> {
                decode_asset(input).map(|(asset,)| Self { asset })
            }
        }
    )*};
}
asset_arguments!(MarkPx, OraclePx, SpotPx, BestBidOffer);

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
    let arguments = match decode::<A>(input) {
        Some(arguments) => arguments,
        None => return Err(Halt::Other("Invalid input".to_string().into())),
    };
    let encoded = read(arguments)?;
    let bytes = Bytes::from(encoded.into_boxed_slice());
    let gas_used = gas + GAS_PER_BYTE * bytes.len() as u64;
    if gas_used > gas_limit {
        return Err(Halt::OutOfGas);
    }
    Ok(ReadOutput { bytes, gas_used })
}

/// Everything after the two entry checks. As a function of its own that LLVM inlines, its blocks
/// stand before the second `OutOfGas` block of the caller, as in the node.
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
fn read_mark(dexes: &Clearinghouses, asset: u64) -> Result<u64, Halt> {
    check_perp(asset, dexes)?;
    let (dex, index) = dexes.locate(asset);
    Ok(dex.rows[index].mark)
}
/// `0x0806`.
#[inline(never)]
fn mark_px(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |MarkPx { asset }| {
        Ok(read_mark(ctx.dexes, perp_asset(asset))?.abi_encode())
    })
}

fn read_oracle(dexes: &Clearinghouses, asset: u64) -> Result<u64, Halt> {
    check_perp(asset, dexes)?;
    let (dex, index) = dexes.locate(asset);
    Ok(dex.rows[index].oracle)
}
/// `0x0807`.
#[inline(never)]
fn oracle_px(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |OraclePx { asset }| {
        Ok(read_oracle(ctx.dexes, perp_asset(asset))?.abi_encode())
    })
}

fn spot_market(ctx: &ReadContext<'_>, asset: u32) -> Result<usize, Halt> {
    if assets::is_outcome(asset) {
        match resolve(asset, ctx.dexes, &ctx.spot.assets)? {
            Market::Spot(i) => Ok(i),
            Market::Perp(_) => Err(NodeError::NotSpotAsset.into()),
        }
    } else {
        Ok(assets::spot_asset(asset, &ctx.spot.assets)?)
    }
}
fn read_spot(ctx: &ReadContext<'_>, asset: u32) -> Result<u64, Halt> {
    let index = spot_market(ctx, asset)?;
    Ok(node_state::spot_price(ctx.spot, index, ctx.prices))
}
/// `0x0808`.
#[inline(never)]
fn spot_px(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |SpotPx { asset }| {
        Ok(read_spot(ctx, asset)?.abi_encode())
    })
}

#[inline(never)]
fn book_bbo(second: &[u64; 15], first: &Side) -> Bbo {
    keep((second.as_ptr(), first.0.as_ptr()));
    keep(Bbo {
        bid: 1,
        ask: 2,
        more: 3,
    })
}

fn read_bbo(ctx: &ReadContext<'_>, asset: u32) -> Result<[u64; 2], Halt> {
    Ok(match resolve(asset, ctx.dexes, &ctx.spot.assets)? {
        Market::Spot(index) => {
            let bbo = node_state::spot_bbo(ctx.spot, index, ctx.prices);
            [bbo.bid, bbo.ask]
        }
        Market::Perp(asset) => {
            let book: &Book =
                &ctx.books.dex((asset / 10_000) as usize).books[(asset % 10_000) as usize];
            let bbo = book_bbo(&book.second, &book.first);
            [bbo.bid, bbo.ask]
        }
    })
}
/// `0x080e`.
#[inline(never)]
fn bbo(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |BestBidOffer { asset }| {
        Ok(read_bbo(ctx, asset)?.abi_encode())
    })
}

mod store {
    pub use bole::BoleState;
}

use bole::Reserve;

/// 0x3897200.
#[inline(never)]
fn decode_token(input: &[u8]) -> alloy_sol_types::Result<(u64,)> {
    <(sol_data::Uint<64>,)>::abi_decode_validate(input)
}
struct ReserveArgs {
    token: u64,
}
impl Arguments for ReserveArgs {
    fn decode(input: &[u8]) -> alloy_sol_types::Result<Self> {
        decode_token(input).map(|(token,)| Self { token })
    }
}

/// 0x36a0b30.
#[inline(never)]
pub fn yearly_borrow_rate_bps(reserve: &Reserve) -> u64 {
    reserve.yearly_rate() / bole::BPS
}
/// 0x36a08b0.
#[inline(never)]
pub fn utilization_bps(reserve: &Reserve) -> Result<u64, bole::MathError> {
    Ok(reserve.utilization()? / bole::BPS)
}

pub fn wei(shares: u64, index: u64) -> u64 {
    u64::try_from(u128::from(index) * u128::from(shares) / u128::from(bole::SCALE)).unwrap_or(0)
}

pub type State = (u64, u64, u64, u64, u64, u64, u64, u64);

pub fn to_u64(v: f64) -> u64 {
    let x = if !v.is_finite() {
        0.0
    } else if v < 0.0 || v > u64::MAX as f64 {
        v.clamp(0.0, u64::MAX as f64)
    } else {
        v
    };
    x as u64
}

/// The key lives only as long as the lookup.
#[inline]
pub fn lookup(state: &store::BoleState, token: u64) -> Option<&Reserve> {
    state.reserves.get(&token)
}
#[inline]
pub fn reserve_state(state: &store::BoleState, token: u64) -> Result<State, Halt> {
    let reserve = lookup(state, token).ok_or_else(|| NodeError::Bole(0xc))?;
    let borrowed = wei(reserve.borrow_shares, reserve.borrow_index);
    let supplied = wei(reserve.supply_shares, reserve.supply_index);
    let borrow_rate = yearly_borrow_rate_bps(reserve);
    let utilization = utilization_bps(reserve)
        .ok()
        .ok_or_else(|| NodeError::Bole(0xc))?;
    let util = bole::utilization_f64(reserve)
        .ok()
        .ok_or_else(|| NodeError::Bole(0xc))?;
    let balance = reserve.balance;
    let supply_rate =
        to_u64(borrow_rate as f64 * util * (1.0 - state.fee_rate as f64 / bole::SCALE as f64));
    let oracle_px = reserve.oracle_px;
    let ltv = match reserve.ltv {
        bole::Collateral::Ltv(ltv) => ltv / bole::BPS,
        _ => 0,
    };
    Ok((
        borrow_rate,
        supply_rate,
        balance,
        utilization,
        oracle_px,
        ltv,
        supplied,
        borrowed,
    ))
}
pub fn check_reserve(state: &store::BoleState, token: u64) -> Result<(), NodeError> {
    if !state.reserves.contains_key(&token) {
        return Err(NodeError::Bole(0));
    }
    Ok(())
}

fn check_token(spot: &Spot, token: u64) -> Result<(), NodeError> {
    if token >= spot.tokens.len() as u64 {
        return Err(NodeError::UnknownToken(token));
    }
    Ok(())
}

fn read_reserve(spot: &Spot, state: &store::BoleState, token: u64) -> Result<State, Halt> {
    check_token(spot, token)?;
    check_reserve(state, token)?;
    reserve_state(state, token)
}

/// 0x0812.
#[inline(never)]
fn reserve(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    let (spot, state) = (ctx.spot, ctx.bole);
    let long = input.len() > MAX_INPUT_LEN;
    let gas = BASE_GAS.wrapping_add(GAS_PER_BYTE.wrapping_mul(input.len() as u64));
    if long {
        return Err(Halt::OutOfGas);
    }
    if gas > gas_limit {
        return Err(Halt::OutOfGas);
    }
    finish(input, gas_limit, gas, |ReserveArgs { token }| {
        read_reserve(spot, state, token)
    })
}
/// Build device: weights on the units of `VecDeque` and `L1Map`, so that the ring search and the
/// map methods stay in units of their own.
impl Heavy for bole::L1Map<u64, Mark> {
    #[inline(never)]
    fn heavy(&mut self) {
        let s = self.get(&1).unwrap();
        seq!(5 s);
    }
}
pub struct Mark(pub u64);
trait Heavy {
    fn heavy(&mut self);
}
impl Heavy for std::collections::VecDeque<Mark> {
    #[inline(never)]
    fn heavy(&mut self) {
        let s = &mut self[0];
        seq!(5 s);
    }
}

fn main() {
    keep(&mut bole::L1Map::Tree(std::collections::BTreeMap::from([
        (1, Mark(1)),
    ])))
    .heavy();
    keep(&mut std::collections::VecDeque::from([Mark(1)])).heavy();
    type Read = fn(&ReadContext<'_>, &[u8], u64) -> ReadResult;
    for read in [mark_px as Read, oracle_px, spot_px, bbo, reserve] {
        keep(read);
    }
    keep(errors::traced as fn(&NodeError) -> String);
}
