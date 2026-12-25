//! Driver crate for the second JSON DelayedActionBroadcaster reader of node 115 (0x22ec630, 887 B), called twice from the
//! JSON DelayedAction reader 0x1f5ab90. Independently written, MIT; compiled with rustc 1.95.0, never run.
//! Based on the RE-010-node115-agy-wire-delayed-action JSON driver (which reproduces 0x1f5ab90). Two build devices,
//! not claims about the node source: EvmTxHash sits in its own module (its reader lands in another codegen unit, as
//! the callee 0x298e150 does in the node), and keep_err_drop takes the address of the serde_json::Error drop glue.

use node115_alt_trading_action_deserialize::types::Address;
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
mod evm {
    #[derive(serde::Deserialize)]
    pub struct EvmTxHash(pub alt_evm_primitives::FixedBytes<32>);
}
use evm::EvmTxHash;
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

const _: () = {
    use std::mem::offset_of;
    assert!(std::mem::size_of::<DelayedAction>() == 328);
    assert!(offset_of!(DelayedAction, expires_after) == 0);
    assert!(offset_of!(DelayedAction, action) == 16);
    assert!(offset_of!(DelayedAction, id) == 256);
    assert!(offset_of!(DelayedAction, user) == 272);
    assert!(offset_of!(DelayedAction, is_frontend) == 292);
    assert!(offset_of!(DelayedAction, broadcaster) == 293);
};

fn one(b: &str) -> serde_json::Result<DelayedAction> {
    serde_json::from_str(b)
}
fn many(b: &str) -> serde_json::Result<Vec<DelayedAction>> {
    serde_json::from_str(b)
}
fn actions(b: &str) -> serde_json::Result<Vec<Action>> {
    serde_json::from_str(b)
}
fn ids(b: &str) -> serde_json::Result<Vec<DelayedActionId>> {
    serde_json::from_str(b)
}
fn options(b: &str) -> serde_json::Result<Vec<Option<u64>>> {
    serde_json::from_str(b)
}

pub trait DropsIoError {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
impl DropsIoError for DelayedAction {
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

/// Keeps the cleanup drop of serde_json::Error a by-pointer call (no argument promotion), as at 0x23095a0 in the node.
fn keep_err_drop() {
    black_box(std::ptr::drop_in_place::<serde_json::Error> as unsafe fn(*mut serde_json::Error));
}

fn main() {
    black_box(keep_err_drop as fn());
    black_box([
        <DelayedAction as DropsIoError>::one::<u8> as *const (),
        <DelayedAction as DropsIoError>::two::<u8> as *const (),
    ]);
    black_box(one as fn(_) -> _);
    black_box(many as fn(_) -> _);
    black_box(actions as fn(_) -> _);
    black_box(ids as fn(_) -> _);
    black_box(options as fn(_) -> _);
}

