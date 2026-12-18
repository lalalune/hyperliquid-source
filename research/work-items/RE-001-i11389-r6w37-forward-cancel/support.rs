#![forbid(unsafe_code)]
//! ABI models for callees outside the compared registration and callback bodies.
#![allow(dead_code)]
use std::hint::black_box;
pub struct Server(pub String);
impl Drop for Server {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
