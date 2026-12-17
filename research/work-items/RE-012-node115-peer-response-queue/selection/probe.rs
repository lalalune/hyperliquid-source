#[path = "../../../../src/node115-peer-queue/selection.rs"]
mod selection;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn collect_keys(rows: selection::Rows<'_>) -> Vec<selection::Key> {
    selection::selected(rows)
}

// Keep the shared reserve implementation polymorphic in element layout.
#[no_mangle]
pub fn extend(a: &mut Vec<u64>, b: &[u64], c: &mut Vec<u8>, d: &[u8]) {
    a.extend_from_slice(b);
    c.extend_from_slice(d);
}
