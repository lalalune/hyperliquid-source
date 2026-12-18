#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Event {
    Deposit,
    Invalidate,
    Withdraw,
    Finalize,
    Update,
    Confirm,
    #[cfg(extra)]
    Other,
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct EventId(u64, u64, Event, u64, [u8; 32]);
#[repr(C)]
pub struct Deposit(u64, std::num::NonZeroI32, u32, u32, [u8; 20]);
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Side {
    First,
    Second,
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
#[repr(C)]
#[cfg(not(boolean))]
pub struct Account([u8; 20], Side);
#[cfg(boolean)]
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
#[repr(C)]
pub struct Account([u8; 20], bool);
#[cfg(account)]
type Row = (Account, u64);
#[cfg(bridge)]
type Row = (EventId, Deposit);
#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(
        BTreeMap::from_iter::<<VecDeque<Row> as IntoIterator>::IntoIter> as *const (),
    );
}
