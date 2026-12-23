#![crate_type = "lib"]
use std::collections::{HashMap, VecDeque};
type K = (http::uri::Scheme, http::uri::Authority);
type Waiting = (K, VecDeque<String>);
type Idle = (K, Vec<String>);
const _: () = assert!(size_of::<Waiting>() == 80 && size_of::<Idle>() == 72);
#[unsafe(no_mangle)]
pub fn waiting(map: &mut HashMap<K, VecDeque<String>>, n: usize) {
    map.reserve(n)
}
#[unsafe(no_mangle)]
pub fn idle(map: &mut HashMap<K, Vec<String>>, n: usize) {
    map.reserve(n)
}
#[unsafe(no_mangle)]
pub static WAIT: unsafe fn(*mut Waiting) = std::ptr::drop_in_place::<Waiting>;
#[unsafe(no_mangle)]
pub static IDLE: unsafe fn(*mut Idle) = std::ptr::drop_in_place::<Idle>;
