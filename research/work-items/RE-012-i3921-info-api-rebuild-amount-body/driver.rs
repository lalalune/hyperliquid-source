mod amount;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    for word in std::env::args().skip(1) {
        let bits = u64::from_str_radix(&word, 16).unwrap();
        println!("{}", amount::recovered_amount(f64::from_bits(bits)));
    }
}
