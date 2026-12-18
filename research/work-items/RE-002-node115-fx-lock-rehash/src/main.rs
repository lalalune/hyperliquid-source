#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use rustc_hash::FxBuildHasher;

type V = [u64; 8];

fn main() {
    let names: Vec<&'static str> = vec!["a", "bb", "ccc"];
    let n = std::env::args().count() as u32;
    let mut h: hashbrown::HashMap<(&'static str, u32), V, FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n * 100 {
        h.insert((names[(i % 3) as usize], i), [i as u64; 8]);
        h.entry((names[(i % 2) as usize], i + 1)).or_insert([0; 8])[0] += 1;
    }
    println!("{}", std::hint::black_box(h).len());
    let mut x0: hashbrown::HashMap<u64, u8, FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x0.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x0).len());
    let mut x1: hashbrown::HashMap<u64, u16, FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x1.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x1).len());
    let mut x2: hashbrown::HashMap<u64, u32, FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x2.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x2).len());
    let mut x3: hashbrown::HashMap<u64, u64, FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x3.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x3).len());
    let mut x4: hashbrown::HashMap<u64, (u64, u64), FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x4.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x4).len());
    let mut x5: hashbrown::HashMap<u64, [u64; 3], FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x5.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x5).len());
    let mut x6: hashbrown::HashMap<u64, [u64; 5], FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x6.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x6).len());
    let mut x7: hashbrown::HashMap<u64, [u64; 7], FxBuildHasher> = hashbrown::HashMap::default();
    for i in 0..n as u64 * 50 { x7.insert(i, Default::default()); }
    println!("{}", std::hint::black_box(x7).len());
}
