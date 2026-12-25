//! Stand-in for the node 115 rayon chain collect whose b side runs inline: a.par_iter().chain(b.par_iter()).map(f).filter_map(g).collect::<Vec<22-byte row>>().
use rayon::prelude::*;
mod rows;
use rows::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
pub struct Env(pub u64);
impl Env {
    #[inline(never)]
    fn pick<S: ?Sized, T: Default>(&self, s: &S) -> Option<T> { black_box(s); (self.0 > 3).then(T::default) }
    #[inline(never)]
    fn turn<S: ?Sized, T: Default>(&self, s: &S) -> T { black_box((s, self)); T::default() }
}
#[inline(never)]
fn c3(a: &[Row<5>], b: &[Row<5>], env: &Env, o: &Env) -> Vec<Tagged> { a.par_iter().chain(b.par_iter()).map(|s| o.turn::<_, u64>(s)).filter_map(|s| env.pick::<_, Tagged>(&s)).collect() }
fn main() {
    let w = black_box(vec![Row([1u64; 5]); 64]);
    let e = Env(black_box(4));
    drop(black_box(c3(&w, &w, &e, &e)));
}
