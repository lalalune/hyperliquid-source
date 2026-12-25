#![allow(dead_code)]
// Vec<DelayedAction>::clone probe: DelayedAction field list of RE-010-node115-exchange-state-clones/harness misc.rs,
// with the reconstructed Action of RE-005-i3912-action-clone (see README).
use std::hint::black_box;
use node115_action_traits::Action;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod ent {
use super::Action;
#[derive(Clone, Copy)] pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy)] pub struct Address(pub H160);
#[derive(Clone, Copy)] pub struct User(pub Address);
#[derive(Clone, Copy)] pub struct AlloyFixedBytes<const N: usize>(pub [u8; N]);
pub type AlloyB256 = AlloyFixedBytes<32>;
#[derive(Clone, Copy)] pub struct Round(pub u64);
#[derive(Clone)] pub struct DelayedActionId { pub height: Round, pub tx_index: usize }
#[derive(Clone, Copy)] pub struct ExpiresAfter(pub u64);
#[derive(Clone)] pub enum DelayedActionBroadcaster { Evm(AlloyB256), Broadcaster(User) }
#[derive(Clone)] pub struct DelayedAction {
    pub user: User, pub action: Action, pub id: DelayedActionId, pub is_frontend: bool, pub expires_after: Option<ExpiresAfter>, pub broadcaster: DelayedActionBroadcaster,
}
}
pub mod user {
use super::ent::DelayedAction as E;
#[inline(never)] pub fn v1(x: &Vec<E>) -> Vec<E> { x.clone() }
#[inline(never)] pub fn v2(x: &Vec<E>) -> Vec<E> { x.clone() }
}
use ent::DelayedAction as E;
fn main() {
    black_box(user::v1 as fn(&Vec<E>) -> Vec<E>);
    black_box(user::v2 as fn(&Vec<E>) -> Vec<E>);
    println!("{} {}", std::mem::size_of::<E>(), std::mem::size_of::<Action>());
}
