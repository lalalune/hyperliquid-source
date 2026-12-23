extern crate ledger;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(ledger::append as fn(&mut Vec<ledger::Entry>, ledger::Entry));
    std::hint::black_box(ledger::reserve_probe as fn(&mut Vec<ledger::Entry>, usize));
}
