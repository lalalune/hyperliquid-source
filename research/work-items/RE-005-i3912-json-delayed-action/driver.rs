//! Driver crate for the JSON DelayedAction reader. Independently written; compiled, never run.
use node115_alt_trading_action_deserialize::types::{Address, Hash};
use node115_alt_trading_action_deserialize::Action;
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct Round(pub u64);
#[derive(Deserialize)]
pub struct DelayedActionId {
    pub height: Round,
    pub tx_index: usize,
}
#[derive(Deserialize)]
pub struct EvmTxHash(pub Hash);
#[derive(Deserialize)]
pub struct Broadcaster(pub Address);
#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}
#[derive(Deserialize)]
pub struct DelayedAction {
    pub user: Address,
    pub action: Action,
    pub id: DelayedActionId,
    pub is_frontend: bool,
    pub expires_after: Option<u64>,
    pub broadcaster: DelayedActionBroadcaster,
}
// The layout rustc gives this model. The matched body stores the fields at these offsets.
const _: () = {
    use std::mem::offset_of as at;
    assert!(std::mem::size_of::<DelayedAction>() == 328);
    assert!(at!(DelayedAction, expires_after) == 0 && at!(DelayedAction, action) == 16 && at!(DelayedAction, id) == 256);
    assert!(at!(DelayedAction, user) == 272 && at!(DelayedAction, is_frontend) == 292 && at!(DelayedAction, broadcaster) == 293);
};

fn one(b: &str) -> serde_json::Result<DelayedAction> {
    serde_json::from_str(b)
}
fn many(b: &str) -> serde_json::Result<Vec<DelayedAction>> {
    serde_json::from_str(b)
}
// Further users of the shared readers. Without them the readers have one caller and are inlined.
fn actions(b: &str) -> serde_json::Result<Vec<Action>> {
    serde_json::from_str(b)
}
fn ids(b: &str) -> serde_json::Result<Vec<DelayedActionId>> {
    serde_json::from_str(b)
}
fn options(b: &str) -> serde_json::Result<Vec<Option<u64>>> {
    serde_json::from_str(b)
}

/// Two users of the io::Error drop glue, placed in the unit of the Action code (or, with cfg own_unit, of this type).
/// They keep that drop glue out of line and let the drop glue of the serde_json error be inlined.
pub trait DropsIoError {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
#[cfg(not(own_unit))]
type Place = Action;
#[cfg(own_unit)]
type Place = DelayedAction;
impl DropsIoError for Place {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) {
        black_box(std::mem::size_of::<T>());
        unsafe { std::ptr::drop_in_place(p) }
    }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) {
        black_box(std::mem::size_of::<T>());
        unsafe { std::ptr::drop_in_place(p) }
    }
}

fn main() {
    black_box([<Place as DropsIoError>::one::<u8> as *const (), <Place as DropsIoError>::two::<u8> as *const ()]);
    black_box(one as fn(_) -> _);
    black_box(many as fn(_) -> _);
    black_box(actions as fn(_) -> _);
    black_box(ids as fn(_) -> _);
    black_box(options as fn(_) -> _);
}
