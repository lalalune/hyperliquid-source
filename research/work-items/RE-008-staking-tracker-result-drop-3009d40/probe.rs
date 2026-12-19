use alt_state_decode::votes::{
    ActionTracker as Value, ValidatorL1VoteAction as Key, ValidatorL1VoteTracker,
};
use std::collections::{VecDeque, btree_map};
type Answer = Result<ValidatorL1VoteTracker, rmp_serde::decode::Error>;
#[unsafe(no_mangle)]
pub fn release(p: &mut Option<Answer>) {
    drop(p.take());
}
#[unsafe(no_mangle)]
pub fn destructor() -> unsafe fn(*mut Answer) {
    std::ptr::drop_in_place::<Answer>
}
#[cfg(by_ref)]
#[unsafe(no_mangle)]
pub fn io() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place::<std::io::Error>
}
#[unsafe(no_mangle)]
pub fn tree(t: btree_map::IntoIter<Key, Value>) {
    drop(t)
}
#[unsafe(no_mangle)]
pub fn ring(t: VecDeque<(Key, Value)>) {
    drop(t)
}
