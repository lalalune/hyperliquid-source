#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let used = p06entry::all();
    if std::env::args().count() > 1 {
        println!("{}", std::hint::black_box(used).len());
    }
}
