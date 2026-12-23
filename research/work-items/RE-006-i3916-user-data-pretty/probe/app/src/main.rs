#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v = std::hint::black_box(book::OpenOrderTracker { user_to_data: book::SeqMap(Default::default()) });
    println!("{}", book::write(&v));
}
