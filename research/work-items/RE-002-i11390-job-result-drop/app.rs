// SPDX-License-Identifier: MIT
// Compile-only model of the old result destroyed by a cross-pool worker.
mod jem_shim;
use std::collections::{BTreeMap, VecDeque};

#[global_allocator]
static GLOBAL: jem_shim::JemShim = jem_shim::JemShim;

type Rows = Result<VecDeque<[u64; 12]>, BTreeMap<u64, u32>>;
pub struct Pair(pub Rows, pub Rows, pub [u64; 9]);

pub enum Inner {
    Buffers(Vec<[u64; 9]>, Vec<[u64; 9]>, [u64; 10]),
    Maps(Pair),
    Boxed(Box<[u8; 0x1830]>),
}
pub enum Payload {
    Owned(Vec<u8>, Inner),
    Triple(u64, u64, u64),
    C(u64),
    D(u64),
    E(u64),
    F(u64),
}
pub enum JobResult<T> {
    None,
    Ok(T),
    Panic(Box<dyn std::any::Any + Send>),
}
const _: () = assert!(size_of::<JobResult<Payload>>() == 160);

#[unsafe(no_mangle)]
pub fn retain() -> *const () {
    std::ptr::drop_in_place::<JobResult<Payload>> as *const ()
}
#[unsafe(no_mangle)]
pub fn retain_pair() -> *const () {
    std::ptr::drop_in_place::<Pair> as *const ()
}

// Observe the compiler's result tags without executing the object.
#[unsafe(no_mangle)]
pub fn observed_triple(b: u64, c: u64, a: u64) -> JobResult<Payload> {
    JobResult::Ok(Payload::Triple(b, c, a))
}
#[unsafe(no_mangle)]
pub fn observed_none() -> JobResult<Payload> {
    JobResult::None
}
#[unsafe(no_mangle)]
pub fn observed_panic(value: Box<dyn std::any::Any + Send>) -> JobResult<Payload> {
    JobResult::Panic(value)
}
