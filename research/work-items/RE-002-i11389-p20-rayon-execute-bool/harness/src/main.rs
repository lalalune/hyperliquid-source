// RE-002 issue 11389 (MIT): ThreadPool::install from a non-worker thread with a closure that owns a Vec of a
// 24-byte element whose drop is out of line, returning (Option<Vec<u64>>, [u64; 2]). Layout stand-ins chosen to
// reproduce rayon-core StackJob::into_result 0x5448770 of node #115; not the node types. run2 (S, U: layout
// stand-ins) reproduces StackJob::execute 0x5661470 (install closure returning a bool read through a reference).
pub struct T24(pub [u64; 3]);
impl Drop for T24 {
    #[inline(never)]
    fn drop(&mut self) {
        if self.0[0] == 7 { panic!("t24") }
    }
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn run(pool: &rayon_core::ThreadPool, v: Vec<T24>, extra: [u64; 8]) -> (Option<Vec<u64>>, [u64; 2]) {
    pool.install(move || {
        let mut out = Vec::with_capacity(v.len());
        for t in &v { out.push(t.0[1] ^ extra[(t.0[2] & 7) as usize]); }
        (if extra[1] == 3 { None } else { Some(out) }, [extra[0], v.len() as u64])
    })
}

#[repr(C)]
pub struct U { pub pad: [u8; 0xb9a], pub flag: bool }
#[repr(C)]
pub struct S { pub pad: [u64; 0x8a], pub u: &'static U }
#[inline(never)]
pub fn run2(pool: &rayon_core::ThreadPool, s: &S) -> bool {
    pool.install(move || s.u.flag)
}

fn main() {
    let pool = rayon_core::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let n = std::env::args().count() as u64;
    let v: Vec<T24> = (0..n).map(|i| T24([i, i * 3, i * 5])).collect();
    let r = run(&pool, v, [n; 8]);
    std::hint::black_box(r);
    let u: &'static U = Box::leak(unsafe { Box::new_zeroed().assume_init() }); let s = Box::new(S { pad: [n; 0x8a], u });
    std::hint::black_box(run2(&pool, std::hint::black_box(&s)));
}
