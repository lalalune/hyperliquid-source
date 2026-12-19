#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    RequestedValidatorSetUpdate,
    FinalizedValidatorSetUpdate,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id(u64, u64, Event, u64, [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Credit([u8; 20], u64);
pub enum Status {
    Q(Credit),
    N,
}
type Votes = L1Map<[u8; 20], ()>;
pub struct State(Status, L1Map<Credit, (Votes, Votes)>);
const _: () = assert!(size_of::<State>() == 72 && size_of::<Id>() == 64);
type M = L1Map<Id, State>;
pub fn take(m: &mut M, k: &Id) -> Option<State> {
    m.remove(k)
}
pub fn discard(m: &mut M, k: &Id) {
    drop(m.remove(k))
}
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(drop_roots)]
pub fn release(x: State) {
    drop(x)
}

#[cfg(drop_roots)]
pub fn release2(x: M) {
    drop(x)
}
