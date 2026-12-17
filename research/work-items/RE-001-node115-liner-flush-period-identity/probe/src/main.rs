use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    println!("{:?}", node115_base::cadence::FlushGate::configured());
}
