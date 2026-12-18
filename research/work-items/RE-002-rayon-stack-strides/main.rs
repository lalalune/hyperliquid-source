use rayon::prelude::*;
use hl_i3929_tr2_lib::Key;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Pair<'a> = (&'a Key, &'a [u64; 11]);
fn first(items: &[Pair]) -> Vec<Key> {
    items.par_iter().filter_map(|&(k,v)| (v[7] == 0 && v[10] == 0).then(|| *k)).collect()
}
fn second(items: &[Pair]) -> Vec<Key> {
    items.par_iter().filter_map(|&(k,v)| (v[7] | v[10] == 0).then(|| *k)).collect()
}
fn collect<const N: usize, const M: usize>(items: &[[u64; N]], key: u64) -> Vec<[u64; M]> {
    items.par_iter().filter(|v| v[0] == key).map(|v| v[..M].try_into().unwrap()).collect()
}
fn main() {
    std::hint::black_box(first as fn(_) -> _);
    std::hint::black_box(second as fn(_) -> _);
    std::hint::black_box(collect::<19,7> as fn(_,_) -> _);
    std::hint::black_box(collect::<14,4> as fn(_,_) -> _);
}
