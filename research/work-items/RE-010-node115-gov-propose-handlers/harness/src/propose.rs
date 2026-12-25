//! Handler of the governance proposal action.
use lower::{propose, supply, Hash, L1Error, Mode, Proposal, SpotLedger, SpotMeta, Staking, Supply, Time, User};
pub struct Context { pub height: u64, _p: [u64; 3], pub chain: u64 }
#[repr(C)]
pub struct State<const P: usize, const Q: usize> { context: Option<Context>, _p0: [u64; 6], time: Time, _p1: [u32; 5], ledger: SpotLedger, spot_meta: SpotMeta, _p2: [u8; P], mode: Mode, _p3: [u8; Q], staking: Staking }
pub type ShortState = State<{ 0xb9a - 0xc0 }, { 0xd88 - 0xb9b }>;
pub type LongState = State<{ 0x170a - 0xc0 }, { 0x18f8 - 0x170b }>;
const _: [(); 0x60] = [(); std::mem::offset_of!(ShortState, time)];
const _: [(); 0x80] = [(); std::mem::offset_of!(ShortState, ledger)];
const _: [(); 0xb9a] = [(); std::mem::offset_of!(ShortState, mode)];
const _: [(); 0xd88] = [(); std::mem::offset_of!(ShortState, staking)];
const _: [(); 0x170a] = [(); std::mem::offset_of!(LongState, mode)];
const _: [(); 0x18f8] = [(); std::mem::offset_of!(LongState, staking)];
/// Keeps a small helper out of rustc's own inliner; the test disappears after instantiation.
macro_rules! fat { ($t:ty) => { if std::mem::size_of::<$t>() > 1 << 20 { std::process::abort(); } if std::mem::align_of::<$t>() > 1 << 20 { std::process::abort(); } if std::mem::size_of::<$t>() > 1 << 21 { std::process::abort(); } } }
#[repr(C)]
pub struct ProposeAction { title: String, description: String, _p: [u8; 0x29], kind: u8 }
const _: [(); 0x59] = [(); std::mem::offset_of!(ProposeAction, kind)];
/// Reply of a handler, 0x80 bytes; an error takes the free tag 0xf.
pub enum Reply { Pad([u128; 7]), A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, Id(Hash), A12, A13, A14 }
const _: [(); 0x80] = [(); std::mem::size_of::<Result<Reply, L1Error>>()];
#[inline(never)]
pub fn event_hash(mode: Mode, chain: u64, height: u64, index: u64) -> Hash { let mut h = [mode as u8; 32]; h[..8].copy_from_slice(&chain.to_le_bytes()); h[8..16].copy_from_slice(&height.to_le_bytes()); h[16..24].copy_from_slice(&index.to_le_bytes()); h }
/// The first native token test: the value is read before the flag is tested, the error is built before it and dropped when the token exists.
fn native_token<T>(exists: bool, token: T) -> Option<T> { fat!(T); if exists { Some(token) } else { None } }
/// Length limit of a text.
fn bounded<T: AsRef<str>>(text: &T, limit: usize) -> Result<&T, L1Error> {
    fat!(T);
    let checked = if text.as_ref().len() > limit { Err(L1Error::TextTooLong) } else { Ok(text) };
    checked
}
fn staked_supply<T: Into<usize>>(meta: &SpotMeta, token: T, ledger: &SpotLedger, staking: &Staking) -> Result<Supply, L1Error> {
    fat!(T);
    let supply = supply(meta, token.into(), ledger, staking);
    supply
}

macro_rules! handler { ($name:ident) => { pub mod $name { use super::*;
#[inline(never)]
pub fn propose_action<const P: usize, const Q: usize>(action: &ProposeAction, user: &User, state: &mut State<P, Q>) -> Result<Reply, L1Error> {
    let mode = state.mode;
    if mode == Mode::D {
        return Err(L1Error::NotAllowedNow);
    }
    let id = state.context.as_ref().map_or([0u8; 32], |c| event_hash(mode, c.chain, c.height, 0));
    let supply = staked_supply(
        &state.spot_meta,
        native_token(state.ledger.has_native, state.ledger.native).ok_or(L1Error::NoNativeToken)?,
        &state.ledger,
        &state.staking,
    )?;
    propose(&mut state.staking, Proposal {
        title: bounded(&action.title, 100)?.clone(),
        description: bounded(&action.description, 1_000)?.clone(),
        kind: action.kind,
        supply: supply.total,
        time: state.time,
        mode,
        user: *user,
        id,
    })?;
    Ok(Reply::Id(id))
}
} } }
handler!(central);
handler!(timed);
handler!(recording);

pub fn anchor() {
    std::hint::black_box(central::propose_action as fn(_, _, &mut ShortState) -> _);
    std::hint::black_box(timed::propose_action as fn(_, _, &mut ShortState) -> _);
    std::hint::black_box(recording::propose_action as fn(_, _, &mut LongState) -> _);
}
