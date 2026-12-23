// RE-002 issue 11389 (MIT): ThreadPool::install on pool a from a worker of pool b (rayon takes in_worker_cross, a
// StackJob with a SpinLatch). The install closure reads t = s.t and returns R built from fields of t and
// chrono::Utc::now(). S, T and R only reproduce the field offsets the node reads (t+0x10, 0x18, 0x28, 0x60,
// 0x10e8): layout stand-ins chosen to reproduce rayon-core StackJob::execute 0x5668dc0 of node #115, not the node
// types. R's first field is Option<u64> (JobResult::None = 2, Panic = 4 in the node) and the struct literal reads
// b, a, c, e in that order, as the node's loads do.
use chrono::{DateTime, Utc};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy)]
pub enum E { A(u64), B(u64), C(u64) }
#[repr(C)]
pub struct T { pub p0: [u64; 2], pub b: u64, pub a: u64, pub p1: u64, pub c: u64, pub p2: [u64; 6], pub t1: DateTime<Utc>, pub p3: [u8; 0x10e8 - 0x6c], pub e: Option<u64> }
#[repr(C)]
pub struct S { pub pad: [u64; 0x8a], pub t: &'static T }
pub struct R { pub e: Option<u64>, pub a: u64, pub b: u64, pub c: u64, pub t1: DateTime<Utc>, pub t2: DateTime<Utc> }

#[inline(never)]
pub fn run3(inner: &rayon_core::ThreadPool, s: &S) -> R {
    inner.install(move || { let t = s.t; R { b: t.b, a: t.a, c: t.c, e: t.e, t1: t.t1, t2: Utc::now() } })
}

fn main() {
    let a = rayon_core::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let b = rayon_core::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let t: &'static T = Box::leak(unsafe { Box::new_zeroed().assume_init() });
    let s = Box::new(S { pad: [3; 0x8a], t });
    let r = b.install(|| run3(&a, std::hint::black_box(&s)));
    std::hint::black_box(&r);
}
