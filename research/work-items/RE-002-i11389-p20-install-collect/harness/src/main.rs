// RE-002 issue 11389 (MIT): ThreadPool::install from a non-worker thread whose closure collects a parallel map over a
// borrowed Vec into a Vec, with one byte copied out of a captured reference. Layout stand-ins, not the node types.
use rayon::prelude::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct T24(pub [u64; 3]);
impl Drop for T24 {
    #[inline(never)]
    fn drop(&mut self) { if self.0[0] == 7 { panic!("t24") } }
}
#[inline(never)]
pub fn g(x: &[u64; 4], f: u8) -> T24 { T24([x[0], x[1] ^ f as u64, x[2]]) }
#[inline(never)]
pub fn run<'a>(pool: &rayon_core::ThreadPool, v: &'a Vec<[u64; 4]>, flag: &u8) -> (Vec<T24>, &'a Vec<[u64; 4]>) {
    pool.install(move || { let s = v; let f = *flag; (s.par_iter().map(|x| g(x, f)).collect::<Vec<T24>>(), s) })
}
fn main() {
    let pool = rayon_core::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let n = std::env::args().count() as u64;
    let v: Vec<[u64; 4]> = (0..n).map(|i| [i; 4]).collect();
    let fl = n as u8;
    std::hint::black_box(run(&pool, std::hint::black_box(&v), std::hint::black_box(&fl)));
    std::hint::black_box(d1_base::weight::<1>(n));
}
