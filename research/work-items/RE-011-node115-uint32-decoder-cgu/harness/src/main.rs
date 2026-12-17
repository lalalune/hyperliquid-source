//! Clean-room source for four node #115 asset read precompiles.
#![forbid(unsafe_code)]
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

/// `0x3896ec0`, shared by every callback that takes one asset: the
/// sequence form of the `(uint32)` tuple decoder, alone in its own module so
/// that its codegen unit can absorb the alloy `data_type` instances.
mod asset_input {
    use alloy_sol_types::{sol_data, SolType};
    #[inline(never)]
    pub(super) fn decode_asset(input: &[u8]) -> alloy_sol_types::Result<(u32,)> {
        <(sol_data::Uint<32>,)>::abi_decode_sequence_validate(input)
    }
}
use asset_input::decode_asset;

/// Control: the non-tuple decoder. Same code, but its type-check failure names
/// `uint32`, while the target helper 0x3897b10 names `(uint32)`.
#[inline(never)]
pub fn control_uint32(d: &[u8]) -> alloy_sol_types::Result<u32> {
    <sol_data::Uint<32>>::abi_decode_validate(d)
}
#[inline(never)]
pub fn use_control(d: &[u8]) -> Option<u32> {
    control_uint32(d).ok()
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

fn main() {
    keep(use_control as fn(&[u8]) -> Option<u32>);
    type Read = fn(&ReadContext<'_>, &[u8], u64) -> ReadResult;
    for read in [mark_px as Read, oracle_px, spot_px, bbo] {
        keep(read);
    }
    keep(errors::traced as fn(&NodeError) -> String);
}
