use node115_alt_trading_action_deserialize::Action;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn a(b: &[u8]) -> serde_json::Result<Action> {
    serde_json::from_slice(b)
}
fn s(b: &str) -> serde_json::Result<Action> {
    serde_json::from_str(b)
}
fn v(b: serde_json::Value) -> serde_json::Result<Action> {
    serde_json::from_value(b)
}
fn m(b: &[u8]) -> Result<Action, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
fn r(b: std::io::BufReader<std::fs::File>) -> Result<Action, rmp_serde::decode::Error> {
    rmp_serde::from_read(b)
}
use node115_alt_trading_action_deserialize::types::{Address, Asset};
use std::collections::BTreeSet;
#[inline(never)]
fn ca(s: BTreeSet<Address>) -> Vec<Address> {
    s.into_iter().collect()
}
#[inline(never)]
fn cs(s: BTreeSet<Asset>) -> Vec<Asset> {
    s.into_iter().collect()
}
use node115_alt_trading_action_deserialize::types::{H256};
use node115_alt_trading_action_deserialize::vote_global::User;
use serde::Deserialize as De;
#[derive(De, Clone, Copy)] pub struct Round(pub u64);
#[derive(De, Clone, Copy)] pub struct ExpiresAfter(pub u64);
#[derive(De)] pub struct DelayedActionId { pub height: Round, pub tx_index: usize }
#[derive(De)] pub enum DelayedActionBroadcaster { Evm(H256), Broadcaster(User) }
#[derive(De)] pub struct DelayedAction {
    pub user: User, pub action: Action, pub id: DelayedActionId, pub is_frontend: bool, pub expires_after: Option<ExpiresAfter>, pub broadcaster: DelayedActionBroadcaster,
}
type D = Vec<DelayedAction>;
fn d0(b: &[u8]) -> serde_json::Result<D> { serde_json::from_slice(b) }
fn d1(b: &str) -> serde_json::Result<D> { serde_json::from_str(b) }
fn d2(b: &[u8]) -> Result<D, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
fn d3(b: std::io::BufReader<std::fs::File>) -> Result<D, rmp_serde::decode::Error> { rmp_serde::from_read(b) }
fn main() {
    black_box(d0 as fn(_) -> _); black_box(d1 as fn(_) -> _); black_box(d2 as fn(_) -> _); black_box(d3 as fn(_) -> _);
    black_box(ca as fn(_) -> _);
    black_box(cs as fn(_) -> _);
    black_box(a as fn(_) -> _);
    black_box(s as fn(_) -> _);
    black_box(v as fn(_) -> _);
    black_box(m as fn(_) -> _);
    black_box(r as fn(_) -> _);
}
