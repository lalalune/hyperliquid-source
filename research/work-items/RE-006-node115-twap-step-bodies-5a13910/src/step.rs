//! One step of a running TWAP: layout and names are ours, the control flow is compared with node #115.
use base::{l1_map::L1Map, nonnegative, time::Time, whole};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::hint::black_box;
use std::time::Duration;

const STEP: f64 = 30.0;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
pub struct Request { pub asset: usize, pub sz: u64, pub seconds: f64, pub limit_px: u64, pub flags: [bool; 3] }
#[repr(C)]
pub struct Running { pub request: Request, pub start: u64, pub executed: u64, pub notional: u64, pub steps: u64, pub due: Time, pub user: User }
const _: [(); 0x68] = [(); size_of::<Running>()];
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Due { pub time: Time, pub user: User, pub id: u64 }
pub enum Status { Activated, Terminated, Finished, Error(String), Waiting }
#[repr(C)]
pub struct State { _p: [u64; 12], pub time: Time }

/// Both markets run the same step; they differ in the row type and in the function that ends a TWAP.
macro_rules! tracker { ($name:ident, $event:ident, $order:ident, $finish:literal, $mark:literal) => {
pub struct $event(pub [u64; 8]);
pub struct $order(pub Running);
#[repr(C)]
pub struct $name { pub queue: BinaryHeap<Reverse<Due>>, pub users: L1Map<User, L1Map<u64, $order>> }
impl $name {
    /// Stand-in for the removal in RE-006-node115-twap-removal-event; only the call is compared.
    #[inline(never)]
    #[unsafe(export_name = $finish)]
    pub fn finish(&mut self, user: &User, id: u64, status: Status, state: &State, events: &mut Vec<$event>) {
        black_box(($mark, self as *mut Self, user, id, &status, state, events as *mut Vec<$event>));
    }
    /// Move the due moment 30 s on, catch up with the block time once, then queue the TWAP again or end it.
    #[inline(never)]
    pub fn advance(&mut self, user: User, id: u64, state: &State, events: &mut Vec<$event>) {
        let Some($order(twap)) = self.users.entry(user).or_default().get_mut(&id) else { return };
        let mut due = twap.due + Duration::from_secs(30);
        let now = state.time;
        if due < now {
            let late = now.seconds_since(due);
            let steps = nonnegative(late / STEP).ceil();
            let gap = nonnegative(steps * STEP);
            due = due + base::time::duration_from_seconds(gap);
        }
        twap.due = due;
        twap.steps = twap.steps.saturating_add(1);
        if twap.executed >= twap.request.sz || twap.steps > whole(nonnegative(twap.request.seconds / 60.0)).saturating_mul(2).saturating_add(1) {
            self.finish(&user, id, Status::Finished, state, events);
        } else {
            self.queue.push(Reverse(Due { time: due, user, id }));
        }
    }
}
}}
tracker!(PerpTracker, Event, Perp, "finish_perp", 1u8);
tracker!(SpotTracker, SpotEvent, Spot, "finish_spot", 2u8);
