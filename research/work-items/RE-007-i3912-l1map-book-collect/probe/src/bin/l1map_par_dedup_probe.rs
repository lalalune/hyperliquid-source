#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use l1map_par_dedup::{collect, collect_books, count_for, collect_pair, collect_rows, collect_set, L1Map};

fn main() {
    let n = std::env::args().count() as u8;
    let s: Vec<([u8; 20], u64)> = (0..n).map(|i| ([i; 20], i as u64)).collect();
    match collect(&s, &7) {
        L1Map::Small(d) => println!("{}", d.len()),
        L1Map::Large(b) => println!("{}", b.len()),
    }
    let sizes = [
        match collect_set(&s) { L1Map::Small(d) => d.len(), L1Map::Large(b) => b.len() },
        match collect_pair(&s, &3) { L1Map::Small(d) => d.len(), L1Map::Large(b) => b.len() },
        match collect_rows(&s, &2) { L1Map::Small(d) => d.len(), L1Map::Large(b) => b.len() },
    ];
    println!("{:?}", sizes);
    let ks: Vec<(u64, bool)> = (0..n as u64).map(|i| (i, i % 2 == 0)).collect();
    let kr: Vec<&(u64, bool)> = ks.iter().collect();
    let c = l1map_par_dedup::Book { ids: (0..n as u64).collect(), levels: (0..n as u64).map(|i| (i, i)).collect(), live: n > 2 };
    match collect_books(&kr, &c, &s.iter().map(|x| x.1).collect::<Vec<u64>>()) { L1Map::Small(d) => println!("{}", d.len()), L1Map::Large(b) => println!("{}", b.len()) }
    let rows: Vec<l1map_par_dedup::Row> = (0..n).map(|i| l1map_par_dedup::Row { head: [i as u64; 15], who: Some([i; 20]), tail: [0; 2] }).collect();
    println!("{}", count_for(&rows, &[1; 20]));
}
