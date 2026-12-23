use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let c = black_box(revm_precompile::interface::crypto());
    let v: Vec<u8> = std::env::args().flat_map(|a| a.into_bytes()).collect();
    let p = revm_precompile::Precompiles::latest();
    for a in p.addresses() { if let Some(x) = p.get(a) { let _ = black_box(x.execute(&v, 1_000_000, 0)); } }
    let e = black_box(revm_context_interface::result::InvalidTransaction::PriorityFeeGreaterThanMaxFee);
    println!("{} {:?}", e, e);
    println!("{:?}", c);
}
