//! Stand-in probe: ThreadPool::install called from a thread outside the pool, so rayon-core runs the closure
//! through in_worker_cold and a StackJob<LatchRef<LockLatch>, _, R>. The closure reads three words behind an Arc
//! field at offset 0x450 and returns the first variant of a 160-byte enum, as 0x5669040 does. The types are not
//! recovered node types.
use std::hint::black_box;
use std::sync::Arc;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
pub struct Inner { pub a: u64, pub b: u64, pub c: u64 }
#[repr(C)]
pub struct S { pub pad: [u64; 138], pub arc: Arc<Inner> }
pub enum R { A(u64, u64, u64), B, C, D, E, Big(String, [u64; 17]) }
#[inline(never)]
fn go(pool: &rayon::ThreadPool, s: &S) -> R { pool.install(|| { let i = &*s.arc; R::A(i.b, i.c, i.a) }) }
fn main() {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let s = black_box(S { pad: [0; 138], arc: Arc::new(Inner { a: 1, b: 2, c: 3 }) });
    let r = black_box(go(&pool, &s));
    if let R::Big(t, _) = r { black_box(t); }
}
