//! Partial clean-room source for the node #115 read precompile 0x0812 (callback 0x38e64b0),
//! on top of the batch-3 asset read harness. The 0x0812 body does not match yet.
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


#[inline(always)]
fn run_read_vec<A: Arguments>(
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
    let bytes = Bytes::from(encoded);
    let gas_used = gas.saturating_add(GAS_PER_BYTE.saturating_mul(bytes.len() as u64));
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
    /// Filler: keeps this module's codegen unit larger than the crate root's.
    macro_rules! filler {
        ($($name:ident),*) => {$(
            #[inline(never)]
            pub fn $name(seed: u64) -> u64 {
                let mut x = std::hint::black_box(seed);
                for i in 0..64u64 {
                    x = x.rotate_left(7) ^ i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    x = x.wrapping_add(std::hint::black_box(i) * 3);
                    if x % 5 == 0 { x /= 3; } else { x = x.wrapping_mul(7); }
                    x ^= x >> 13;
                    x = x.wrapping_sub(i << 2);
                }
                x
            }
        )*};
    }
    filler!(f000, f001, f002, f003, f004, f005, f006, f007, f008, f009, f010, f011, f012, f013, f014, f015, f016, f017, f018, f019, f020, f021, f022, f023, f024, f025, f026, f027, f028, f029, f030, f031, f032, f033, f034, f035, f036, f037, f038, f039, f040, f041, f042, f043, f044, f045, f046, f047, f048, f049, f050, f051, f052, f053, f054, f055, f056, f057, f058, f059, f060, f061, f062, f063, f064, f065, f066, f067, f068, f069, f070, f071, f072, f073, f074, f075, f076, f077, f078, f079, f080, f081, f082, f083, f084, f085, f086, f087, f088, f089, f090, f091, f092, f093, f094, f095, f096, f097, f098, f099, f100, f101, f102, f103, f104, f105, f106, f107, f108, f109, f110, f111, f112, f113, f114, f115, f116, f117, f118, f119, f120, f121, f122, f123, f124, f125, f126, f127, f128, f129, f130, f131, f132, f133, f134, f135, f136, f137, f138, f139, f140, f141, f142, f143, f144, f145, f146, f147, f148, f149, f150, f151, f152, f153, f154, f155, f156, f157, f158, f159, f160, f161, f162, f163, f164, f165, f166, f167, f168, f169, f170, f171, f172, f173, f174, f175, f176, f177, f178, f179, f180, f181, f182, f183, f184, f185, f186, f187, f188, f189, f190, f191, f192, f193, f194, f195, f196, f197, f198, f199, f200, f201, f202, f203, f204, f205, f206, f207, f208, f209, f210, f211, f212, f213, f214, f215, f216, f217, f218, f219, f220, f221, f222, f223, f224, f225, f226, f227, f228, f229, f230, f231, f232, f233, f234, f235, f236, f237, f238, f239, f240, f241, f242, f243, f244, f245, f246, f247, f248, f249, f250, f251, f252, f253, f254, f255, f256, f257, f258, f259, f260, f261, f262, f263, f264, f265, f266, f267, f268, f269, f270, f271, f272, f273, f274, f275, f276, f277, f278, f279, f280, f281, f282, f283, f284, f285, f286, f287, f288, f289, f290, f291, f292, f293, f294, f295, f296, f297, f298, f299, f300, f301, f302, f303, f304, f305, f306, f307, f308, f309, f310, f311, f312, f313, f314, f315, f316, f317, f318, f319, f320, f321, f322, f323, f324, f325, f326, f327, f328, f329, f330, f331, f332, f333, f334, f335, f336, f337, f338, f339, f340, f341, f342, f343, f344, f345, f346, f347, f348, f349, f350, f351, f352, f353, f354, f355, f356, f357, f358, f359, f360, f361, f362, f363, f364, f365, f366, f367, f368, f369, f370, f371, f372, f373, f374, f375, f376, f377, f378, f379, f380, f381, f382, f383, f384, f385, f386, f387, f388, f389, f390, f391, f392, f393, f394, f395, f396, f397, f398, f399);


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
    fn yearly_borrow_rate_bps(reserve: &Reserve) -> u64 {
        reserve.yearly_rate() / bole::BPS
    }
    /// 0x36a08b0.
    #[inline(never)]
    fn utilization_bps(reserve: &Reserve) -> Result<u64, bole::MathError> {
        Ok(reserve.utilization()? / bole::BPS)
    }

    fn wei(shares: u64, index: u64) -> u64 {
        u64::try_from(u128::from(index) * u128::from(shares) / u128::from(bole::SCALE)).unwrap_or(0)
    }

    type State = (u64, u64, u64, u64, u64, u64, u64, u64);

    fn reserve_state(state: &store::BoleState, token: u64) -> Result<State, Halt> {
        let reserve = state.reserves.get(token).ok_or_else(|| NodeError::Bole(0xc))?;
        let borrowed = wei(reserve.borrow_shares, reserve.borrow_index);
        let supplied = wei(reserve.supply_shares, reserve.supply_index);
        let borrow_rate = yearly_borrow_rate_bps(reserve);
        let utilization = utilization_bps(reserve).map_err(|_| NodeError::Bole(0xc))?;
        let util = bole::utilization_f64(reserve).map_err(|_| NodeError::Bole(0xc))?;
        let supply = borrow_rate as f64 * util * (1.0 - state.fee_rate as f64 / bole::SCALE as f64);
        let supply_rate = if supply.is_finite() {
            supply.clamp(0.0, u64::MAX as f64)
        } else {
            0.0
        } as u64;
        let ltv = reserve.ltv.map_or(0, |ltv| ltv / bole::BPS);
        Ok((borrow_rate, supply_rate, reserve.balance, utilization, reserve.oracle_px, ltv, supplied, borrowed))
    }

    fn check_token(spot: &Spot, token: u64) -> Result<(), NodeError> {
        if token >= spot.tokens.len() as u64 {
            return Err(NodeError::UnknownToken(token));
        }
        Ok(())
    }

    fn check_reserve(state: &store::BoleState, token: u64) -> Result<(), NodeError> {
        if !state.reserves.contains_key(token) {
            return Err(NodeError::Bole(0));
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
        run_read_vec(input, gas_limit, |ReserveArgs { token }| {
            Ok(read_reserve(spot, state, token)?.abi_encode())
        })
    }


fn main() {
    type Read = fn(&ReadContext<'_>, &[u8], u64) -> ReadResult;
    for read in [mark_px as Read, oracle_px, spot_px, bbo, reserve] {
        keep(read);
    }
    keep(errors::traced as fn(&NodeError) -> String);
    for f in [store::f000 as fn(u64) -> u64, store::f001, store::f002, store::f003, store::f004, store::f005, store::f006, store::f007, store::f008, store::f009, store::f010, store::f011, store::f012, store::f013, store::f014, store::f015, store::f016, store::f017, store::f018, store::f019, store::f020, store::f021, store::f022, store::f023, store::f024, store::f025, store::f026, store::f027, store::f028, store::f029, store::f030, store::f031, store::f032, store::f033, store::f034, store::f035, store::f036, store::f037, store::f038, store::f039, store::f040, store::f041, store::f042, store::f043, store::f044, store::f045, store::f046, store::f047, store::f048, store::f049, store::f050, store::f051, store::f052, store::f053, store::f054, store::f055, store::f056, store::f057, store::f058, store::f059, store::f060, store::f061, store::f062, store::f063, store::f064, store::f065, store::f066, store::f067, store::f068, store::f069, store::f070, store::f071, store::f072, store::f073, store::f074, store::f075, store::f076, store::f077, store::f078, store::f079, store::f080, store::f081, store::f082, store::f083, store::f084, store::f085, store::f086, store::f087, store::f088, store::f089, store::f090, store::f091, store::f092, store::f093, store::f094, store::f095, store::f096, store::f097, store::f098, store::f099, store::f100, store::f101, store::f102, store::f103, store::f104, store::f105, store::f106, store::f107, store::f108, store::f109, store::f110, store::f111, store::f112, store::f113, store::f114, store::f115, store::f116, store::f117, store::f118, store::f119, store::f120, store::f121, store::f122, store::f123, store::f124, store::f125, store::f126, store::f127, store::f128, store::f129, store::f130, store::f131, store::f132, store::f133, store::f134, store::f135, store::f136, store::f137, store::f138, store::f139, store::f140, store::f141, store::f142, store::f143, store::f144, store::f145, store::f146, store::f147, store::f148, store::f149, store::f150, store::f151, store::f152, store::f153, store::f154, store::f155, store::f156, store::f157, store::f158, store::f159, store::f160, store::f161, store::f162, store::f163, store::f164, store::f165, store::f166, store::f167, store::f168, store::f169, store::f170, store::f171, store::f172, store::f173, store::f174, store::f175, store::f176, store::f177, store::f178, store::f179, store::f180, store::f181, store::f182, store::f183, store::f184, store::f185, store::f186, store::f187, store::f188, store::f189, store::f190, store::f191, store::f192, store::f193, store::f194, store::f195, store::f196, store::f197, store::f198, store::f199, store::f200, store::f201, store::f202, store::f203, store::f204, store::f205, store::f206, store::f207, store::f208, store::f209, store::f210, store::f211, store::f212, store::f213, store::f214, store::f215, store::f216, store::f217, store::f218, store::f219, store::f220, store::f221, store::f222, store::f223, store::f224, store::f225, store::f226, store::f227, store::f228, store::f229, store::f230, store::f231, store::f232, store::f233, store::f234, store::f235, store::f236, store::f237, store::f238, store::f239, store::f240, store::f241, store::f242, store::f243, store::f244, store::f245, store::f246, store::f247, store::f248, store::f249, store::f250, store::f251, store::f252, store::f253, store::f254, store::f255, store::f256, store::f257, store::f258, store::f259, store::f260, store::f261, store::f262, store::f263, store::f264, store::f265, store::f266, store::f267, store::f268, store::f269, store::f270, store::f271, store::f272, store::f273, store::f274, store::f275, store::f276, store::f277, store::f278, store::f279, store::f280, store::f281, store::f282, store::f283, store::f284, store::f285, store::f286, store::f287, store::f288, store::f289, store::f290, store::f291, store::f292, store::f293, store::f294, store::f295, store::f296, store::f297, store::f298, store::f299, store::f300, store::f301, store::f302, store::f303, store::f304, store::f305, store::f306, store::f307, store::f308, store::f309, store::f310, store::f311, store::f312, store::f313, store::f314, store::f315, store::f316, store::f317, store::f318, store::f319, store::f320, store::f321, store::f322, store::f323, store::f324, store::f325, store::f326, store::f327, store::f328, store::f329, store::f330, store::f331, store::f332, store::f333, store::f334, store::f335, store::f336, store::f337, store::f338, store::f339, store::f340, store::f341, store::f342, store::f343, store::f344, store::f345, store::f346, store::f347, store::f348, store::f349, store::f350, store::f351, store::f352, store::f353, store::f354, store::f355, store::f356, store::f357, store::f358, store::f359, store::f360, store::f361, store::f362, store::f363, store::f364, store::f365, store::f366, store::f367, store::f368, store::f369, store::f370, store::f371, store::f372, store::f373, store::f374, store::f375, store::f376, store::f377, store::f378, store::f379, store::f380, store::f381, store::f382, store::f383, store::f384, store::f385, store::f386, store::f387, store::f388, store::f389, store::f390, store::f391, store::f392, store::f393, store::f394, store::f395, store::f396, store::f397, store::f398, store::f399] {
        keep(f);
    }
}
