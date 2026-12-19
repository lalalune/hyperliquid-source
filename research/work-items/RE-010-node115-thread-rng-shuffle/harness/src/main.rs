#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod util {
    use rand::seq::SliceRandom;
    #[inline(never)]
    pub fn shuffled<T>(mut v: Vec<T>) -> Vec<T> {
        v.shuffle(&mut rand::thread_rng());
        v
    }
}
pub mod connections {
    #[inline(never)]
    pub fn peers(v: Vec<(u64, u64)>) -> usize { crate::util::shuffled(v).iter().map(|p| p.0 as usize).sum() }
}
pub mod latency {
    #[inline(never)]
    pub fn sample(v: Vec<(u64, u64)>) -> Option<(u64, u64)> { crate::util::shuffled(v).into_iter().next() }
}
pub mod rpc {
    #[inline(never)]
    pub fn pick(v: Vec<[u8; 20]>) -> Option<[u8; 20]> { crate::util::shuffled(v).pop() }
}
fn main() {
    let v: Vec<(u64, u64)> = std::hint::black_box(vec![(1, 2), (3, 4)]);
    let w: Vec<[u8; 20]> = std::hint::black_box(vec![[0; 20]]);
    println!("{} {:?} {:?}", connections::peers(v.clone()), latency::sample(v), rpc::pick(w));
}
