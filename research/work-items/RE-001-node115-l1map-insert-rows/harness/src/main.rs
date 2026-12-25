//! Driver: keeps one instance per layout crate reachable. Only machine code is compared, nothing is executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    row_flag36::keep();
    row_address_string::keep();
    row_template::keep();
    row_precompile::keep();
    row_proposal::keep();
    row_item_entry::keep();
    row_words3::keep();
}
