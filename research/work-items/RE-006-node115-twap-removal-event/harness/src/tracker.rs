//! TWAP trackers of both markets: only the call boundary of the removal is modelled, the bodies are stand-ins.
use crate::state::State;
use crate::view;
use events::{User, View};
use l1err::L1Error;
use lookup::Meta;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Request { pub asset: usize, pub sz: u64, pub seconds: f64, pub limit_px: u64, pub reduce_only: bool, pub randomize: bool, pub is_buy: bool }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Trigger { pub trigger_px: u64, pub above: bool, pub request: Request, pub time: u64, pub user: User }
const _: [(); 0x58] = [(); std::mem::size_of::<Trigger>()];
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Running { pub request: Request, pub time: u64, pub executed: u64, pub notional: u64, pub rest: [u8; 20], pub user: User }
const _: [(); 0x68] = [(); std::mem::size_of::<Running>()];

/// What the perpetual tracker returns: a TWAP that waits for its trigger price or one that runs.
pub enum Twap { Trigger(Trigger), Running(Running) }
const _: [(); 0x70] = [(); std::mem::size_of::<Twap>()];
impl Twap {
    pub fn asset(&self) -> usize {
        match self {
            Twap::Trigger(twap) => twap.request.asset,
            Twap::Running(twap) => twap.request.asset,
        }
    }
    pub fn view(&self, meta: &Meta) -> View {
        match self {
            Twap::Trigger(twap) => view::trigger(twap, meta),
            Twap::Running(twap) => view::running(twap, meta),
        }
    }
}
/// The same for the spot market.
pub enum SpotTwap { Trigger(Trigger), Running(Running) }
impl SpotTwap {
    pub fn view<S: State>(&self, state: &S) -> View {
        match self {
            SpotTwap::Trigger(twap) => view::spot_trigger(twap, state.spot_meta()),
            SpotTwap::Running(twap) => view::spot_running(twap, state.spot_meta()),
        }
    }
}
pub struct SpotMeta { pub words: [u64; 8] }

pub struct Tracker { pub words: [u64; 16] }
impl Tracker {
    #[inline(never)]
    pub fn take(&mut self, mut user: User, id: u64) -> Result<Twap, L1Error> { black_box((self, &mut user, id)); black_box(Err(L1Error::MissingTwap)) }
}
pub struct SpotTracker { pub words: [u64; 17] }
impl SpotTracker {
    #[inline(never)]
    pub fn take(&mut self, mut user: User, id: u64) -> Result<SpotTwap, L1Error> { black_box((self, &mut user, id)); black_box(Err(L1Error::MissingTwap)) }
}
