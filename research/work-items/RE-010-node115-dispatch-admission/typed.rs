#![allow(dead_code)]
#![forbid(unsafe_code)]
#[path = "../../../src/action-dispatch/src/classifier.rs"]
mod classifier;
#[path = "../../../src/action-dispatch/src/dispatch.rs"]
mod dispatch;

#[repr(u64)]
pub enum Vote {
    First([u64; 29]),
    Last = 133,
}
pub fn classify(action: &dispatch::Action<[u64; 29], Vote>) -> u8 {
    action.reduction_flag()
}
