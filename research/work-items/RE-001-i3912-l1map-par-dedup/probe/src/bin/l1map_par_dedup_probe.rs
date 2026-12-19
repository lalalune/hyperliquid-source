#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use l1map_par_dedup::{collect, L1Map};

fn main() {
    let n = std::env::args().count() as u8;
    let s: Vec<([u8; 20], u64)> = (0..n).map(|i| ([i; 20], i as u64)).collect();
    match collect(&s, &7) {
        L1Map::Small(d) => println!("{}", d.len()),
        L1Map::Large(b) => println!("{}", b.len()),
    }
}
