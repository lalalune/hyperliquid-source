use revm_context::journal::{JournalInner, JournalEntry};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<JournalInner<JournalEntry>> as *const ());
}
