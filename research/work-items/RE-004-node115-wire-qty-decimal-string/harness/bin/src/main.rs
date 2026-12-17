#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let x = std::hint::black_box(5u64);
    println!("{}", hl_wq115_l1::wire_qty_to_string(x));
}
