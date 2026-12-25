//! MessagePack reader of the margin table map. The row vector comes from the length-hint helper of crate `state_map_b`.
#![forbid(unsafe_code)]
use family_b::votes::MarginTableId;
use margin_rows::margin::MarginTable;
use state_map_b::L1Map;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    let _ = std::hint::black_box(rmp_serde::from_slice::<L1Map<MarginTableId, MarginTable>>(text.as_bytes()));
}
