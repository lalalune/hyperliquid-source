// RE-002 issue 11389 (MIT): ThreadPool::install on pool a from a worker of pool b (in_worker_cross, StackJob with a
// SpinLatch). The install closure reads t = s.t and returns R::B with three words of t. S, T and R are layout
// stand-ins for rayon-core StackJob::execute 0x5663a50 of node 115, not the node types.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct T { pub p0: [u64; 2], pub a: u64, pub b: u64, pub c: u64 }
#[repr(C)]
pub struct S { pub pad: [u64; 0x8a], pub t: &'static T }
pub enum Inner { P(Vec<[u64; 9]>, Vec<[u64; 9]>, [u64; 11]), Q(Box<[u8; 0x1830]>), Y(String) }
pub enum R { B(u64, u64, u64), C(u64), D(u64), E(u64), F(u64), A(Vec<u8>, Inner) }

#[inline(never)]
pub fn run3(inner: &rayon_core::ThreadPool, s: &S) -> R {
    inner.install(move || { let t = s.t; R::B(t.b, t.c, t.a) })
}

fn main() {
    let a = rayon_core::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let b = rayon_core::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let t: &'static T = Box::leak(Box::new(T { p0: [0; 2], a: 1, b: 2, c: 3 }));
    let s = Box::new(S { pad: [3; 0x8a], t });
    let r = b.install(|| run3(&a, std::hint::black_box(&s)));
    std::hint::black_box(&r);
}
