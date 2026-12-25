use core::hash::BuildHasher;
use rustc_hash::FxBuildHasher;

fn main() {
    let f: fn(&FxBuildHasher, &'static str) -> u64 = <FxBuildHasher as BuildHasher>::hash_one::<&str>;
    let f = std::hint::black_box(f);
    let s: &'static str = std::env::args().next().unwrap_or_default().leak();
    println!("{}", f(&FxBuildHasher, s));
}
